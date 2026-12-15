#!/usr/bin/env python3
"""Download and classify recent AIX security fixes."""

import argparse
import html
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path


DEFAULT_URL = "https://aix.software.ibm.com/aix/efixes/security/"
CHUNK_SIZE = 1024 * 1024


class DirectoryParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.rows = []
        self._in_row = False
        self._current = None

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self._current = href

    def handle_endtag(self, tag):
        if tag == "a" and self._current:
            self.rows.append(self._current)
            self._current = None


def build_parser():
    parser = argparse.ArgumentParser(
        description="Download and classify recent AIX security fixes.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "-d", "--days",
        type=positive_int,
        default=30,
        metavar="DAYS",
        help="Include files modified within this many days.",
    )
    parser.add_argument(
        "-p", "--package",
        type=str,
        default=None,
        metavar="PACKAGE",
        help="Download a specific package name, independent of --days.",
    )
    parser.add_argument(
        "-o", "--output",
        type=Path,
        default=Path("aix_security_fixes"),
        metavar="DIRECTORY",
        help="Root directory for downloaded fixes and manifest.",
    )
    parser.add_argument(
        "-u", "--url",
        default=DEFAULT_URL,
        metavar="URL",
        help="AIX security fixes directory URL.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="List matching files without downloading or extracting them.",
    )
    parser.add_argument(
        "--include-all",
        action="store_true",
        help="Download every file in the listing instead of only fix archives.",
    )
    parser.add_argument(
        "--timeout",
        type=positive_int,
        default=60,
        metavar="SECONDS",
        help="HTTP timeout for directory and file requests.",
    )
    return parser


def positive_int(value):
    try:
        result = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an integer")
    if result < 1:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return result


def fetch_text(url, timeout):
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "aix-security-fetch/1.0"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        charset = response.headers.get_content_charset() or "utf-8"
        return response.read().decode(charset, errors="replace")


def parse_apache_listing(html_text):
    """Parse href, text and Apache-style date/size rows."""
    entries = []
    pattern = re.compile(
        r'href="([^"]+)"[^>]*>([^<]+)</a>\s+'
        r'(\d{4}-\d{2}-\d{2}[^\s<]*(?:\s+\d{2}:\d{2})?)',
        re.IGNORECASE,
    )
    for match in pattern.finditer(html_text):
        href = html.unescape(match.group(1))
        name = html.unescape(match.group(2)).strip()
        date_text = html.unescape(match.group(3)).strip()
        if not href or href.startswith("?") or href in ("../", "/"):
            continue
        try:
            modified = parsedate_to_datetime(date_text)
        except (TypeError, ValueError, OverflowError):
            try:
                modified = datetime.strptime(date_text, "%Y-%m-%d %H:%M")
            except ValueError:
                modified = None
        entries.append({
            "name": name,
            "href": href,
            "modified": modified,
        })
    return entries


def is_fix_archive(name):
    lower = name.lower()
    if lower.endswith((".asc", ".sig", ".4ksig", ".asc.sig")):
        return False
    if lower.endswith(".epkg.z"):
        return True
    if not lower.endswith((".tar", ".tar.z")):
        return False
    return "_fix" in lower or "ifix" in lower or "_advisory" in lower


def package_stem(name):
    lower = name.lower()
    for suffix in (".tar.z", ".tar", ".asc", ".epkg.z", ".sig", ".4ksig"):
        if lower.endswith(suffix):
            return name[:-len(suffix)]
    return name


def find_package_entries(entries, package):
    requested = package_stem(package.strip().strip("/"))
    matches = []
    for entry in entries:
        candidate = package_stem(entry["name"])
        if candidate.lower() == requested.lower():
            matches.append(entry)
        elif entry["name"].lower().startswith(requested.lower() + "."):
            matches.append(entry)
    return matches


def manifest_name_for_package(package, archive_name=None):
    stem = package_stem(package)
    if archive_name:
        stem = package_stem(archive_name)
    advisory_name = advisory_name_for_archive(stem + ".tar")
    if advisory_name:
        stem = package_stem(advisory_name)
    return f"manifest_{stem}.json"


def find_existing_manifest(manifest_name, output_root):
    candidates = []
    for directory in (output_root, Path("aix_security_fixes"), Path("installp")):
        if directory not in candidates:
            candidates.append(directory)
    for directory in candidates:
        path = directory / manifest_name
        if path.is_file():
            return path
    return None


def write_manifest(directory, name, manifest):
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return path


def manifest_directory_for_package(package_mappings, output_root, extracted_root):
    epkg_present = any(
        path.is_file() and path.name.lower().endswith(".epkg.z")
        for path in extracted_root.rglob("*")
    )
    rte_present = any(
        path.is_file() and ".rte." in path.name.lower()
        for path in extracted_root.rglob("*")
    )
    sections = {
        mapping.get("section")
        for mapping in package_mappings
        if isinstance(mapping, dict)
    }

    if epkg_present or "FILESSET" not in sections:
        if epkg_present:
            return Path("aix_security_fixes")
    if rte_present or sections == {"FILESSET"} or "INSTALLP" in sections:
        return Path("installp")
    return output_root


def advisory_name_for_archive(name):
    lower = name.lower()
    if lower.endswith(".tar.z"):
        stem = name[:-6]
    elif lower.endswith(".tar"):
        stem = name[:-4]
    else:
        return None

    match = re.search(r"(.+?)(?:_|\.)(?:ifix|fix)(\d*)(?:_|$)", stem, re.IGNORECASE)
    if match:
        prefix, number = match.groups()
        suffix = number
        return f"{prefix}_advisory{suffix}.asc"
    return re.sub(r"(?i)(?:ifix|fix)", "advisory", stem) + ".asc"


def parse_aix_advisory(text):
    mappings = []
    lines = text.splitlines()
    in_aix_table = False
    for line in lines:
        stripped = line.strip()
        if re.match(r"^AIX\s+Level\s+Fix\b", stripped, re.IGNORECASE):
            in_aix_table = True
            continue
        if in_aix_table:
            if re.match(r"^VIOS\s+Level\b", stripped, re.IGNORECASE):
                break
            if re.match(r"^[-=]+$", stripped):
                continue
            if not stripped or re.match(r"^(VIOS Level|IMPORTANT|AIX and|FIXES)\b", stripped, re.IGNORECASE):
                if mappings:
                    break
                continue
            match = re.match(r"^(\d+\.\d+(?:\.\d+)+)\s+(\S+)\s*$", stripped)
            if match:
                level, fix = match.groups()
                mappings.append({"level": level, "fix": fix})
            elif mappings:
                break
    return mappings


def parse_generic_fix_advisory(text):
    mappings = {"AIX": [], "VIOS": []}
    current_product = None
    for line in text.splitlines():
        stripped = line.strip()
        if re.match(r"^AIX\s+Level\b", stripped, re.IGNORECASE):
            current_product = "AIX"
            continue
        if re.match(r"^VIOS\s+Level\b", stripped, re.IGNORECASE):
            current_product = "VIOS"
            continue
        if re.match(r"^[-=]+$", stripped):
            continue
        if not current_product:
            continue
        match = re.match(r"^(\d+(?:\.\d+)*)\s+(\S+\.(?:tar\.Z|epkg\.Z|rte))\b", stripped)
        if match:
            level, fix = match.groups()
            mappings[current_product].append({
                "level": level,
                "fix": fix,
            })
    return mappings


def parse_affected_products(text):
    affected = {"AIX": [], "VIOS": []}
    in_section = False
    for line in text.splitlines():
        stripped = line.strip()
        if re.match(r"^AFFECTED PRODUCTS AND VERSIONS:", stripped, re.IGNORECASE):
            in_section = True
            continue
        if not in_section:
            continue
        if not stripped:
            if affected["AIX"] or affected["VIOS"]:
                break
            continue
        match = re.match(r"^(AIX|VIOS)\s+(.+)$", stripped, re.IGNORECASE)
        if match:
            product, versions = match.groups()
            for version in re.findall(r"\d+\.\d+", versions):
                if version not in affected[product.upper()]:
                    affected[product.upper()].append(version)
        elif affected["AIX"] or affected["VIOS"]:
            break
    return affected


def parse_fix_table(text):
    fixes = []
    for line in text.splitlines():
        match = re.match(r"^\S+\s+(\S+)\s+key_w_fix\b", line.strip())
        if match:
            fix = match.group(1)
            if fix not in fixes:
                fixes.append(fix)
    return fixes


def parse_vios_advisory(text):
    mappings = []
    in_vios_table = False
    for line in text.splitlines():
        stripped = line.strip()
        if re.match(r"^VIOS\s+Level\s+Fix\b", stripped, re.IGNORECASE):
            in_vios_table = True
            continue
        if in_vios_table:
            if re.match(r"^[-=]+$", stripped):
                continue
            match = re.match(r"^(\d+\.\d+\.\d+)\s+(\S+)\s*$", stripped)
            if match:
                level, fix = match.groups()
                mappings.append({"level": level, "fix": fix})
            elif mappings and not stripped:
                continue
            elif mappings:
                break
    return mappings


def classifications_from_advisory(text):
    classifications = {
        f"AIX_{mapping['level']}"
        for mapping in parse_aix_advisory(text)
    }
    levels = parse_advisory_levels(text)
    generic = parse_generic_fix_advisory(text)
    for mapping in generic["AIX"]:
        classifications.add(f"AIX_{mapping['level']}")
    for mapping in generic["VIOS"]:
        classifications.add(f"VIOS_{mapping['level']}")
    classifications.update(f"AIX_{level}" for level in levels["AIX"])
    classifications.update(f"VIOS_{level}" for level in levels["VIOS"])
    if not classifications:
        affected = parse_affected_products(text)
        if affected["AIX"]:
            classifications.add("AIX_ALL")
        if affected["VIOS"]:
            classifications.add("VIOS_ALL")
    return sorted(classifications)


def parse_advisory_levels(text):
    aix_levels = set()
    vios_levels = set()

    aix_pattern = re.compile(r"(?<!\d)(7\.\d+\.\d+)(?:\.\d+)?(?!\d)")
    vios_pattern = re.compile(r"(?<!\d)(4\.1\.\d+)(?:\.\d+)?(?!\d)")

    for level in aix_pattern.findall(text):
        aix_levels.add(level)
    for level in vios_pattern.findall(text):
        vios_levels.add(level)

    return {
        "AIX": sorted(aix_levels),
        "VIOS": sorted(vios_levels),
    }


def parse_apar_package_mappings(text):
    section_names = (
        "NIM",
        "SUMA",
        "INSTALL",
        "NFS",
        "LVM",
        "ESAGENT",
        "VNIC",
        "NPIV QoS",
        "IOSCLI",
        "OS Commands",
    )
    mappings = {}
    current_section = None
    current_product = None

    for line in text.splitlines():
        stripped = line.strip()
        section_match = re.match(
            r"^(NIM|SUMA|INSTALL|NFS|LVM|ESAGENT|VNIC|NPIV QoS|IOSCLI|OS Commands)\s*$",
            stripped,
            re.IGNORECASE,
        )
        if section_match:
            current_section = section_match.group(1).upper()
            continue

        if re.match(r"^AIX\s+Level\b.*\bAPAR\b", stripped, re.IGNORECASE):
            current_product = "AIX"
            continue
        if re.match(r"^VIOS\s+(?:Level)?\b.*\bAPAR\b", stripped, re.IGNORECASE):
            current_product = "VIOS"
            continue

        row_match = re.match(
            r"^(\d+\.\d+\.\d+)\s+(IJ\d{5}|IZ\d{5})\b",
            stripped,
            re.IGNORECASE,
        )
        if not row_match or not current_section or not current_product:
            continue

        level, apar = row_match.groups()
        key = apar.upper()
        item = mappings.setdefault(
            key,
            {
                "apar": key,
                "section": current_section,
                "aix": [],
                "vios": [],
            },
        )
        target = "aix" if current_product == "AIX" else "vios"
        if level not in item[target]:
            item[target].append(level)

    for item in mappings.values():
        item["aix"].sort()
        item["vios"].sort()
    return [mappings[key] for key in sorted(mappings)]


def distribute_aggregate_packages(output_root, extracted_root, advisory_text):
    if not advisory_text:
        return []

    mappings = parse_apar_package_mappings(advisory_text)
    assigned = []
    for package in extracted_root.rglob("*"):
        if not package.is_file() or not package.name.lower().endswith(".epkg.z"):
            continue

        apar_match = re.search(r"(IJ\d{5}|IZ\d{5})", package.name, re.IGNORECASE)
        if not apar_match:
            continue
        apar = apar_match.group(1).upper()
        mapping = next(
            (item for item in mappings if item["apar"] == apar),
            None,
        )
        if not mapping:
            continue

        targets = [
            f"AIX_{level}" for level in mapping["aix"]
        ] + [
            f"VIOS_{level}" for level in mapping["vios"]
        ]
        for target in targets:
            target_dir = output_root / target
            target_dir.mkdir(parents=True, exist_ok=True)
            for source in (
                package,
                package.with_name(package.name + ".sig"),
                package.with_name(package.name + ".4Ksig"),
            ):
                if source.is_file():
                    shutil.copy2(source, target_dir / source.name)

        assigned.append({
            "package": package.name,
            "apar": apar,
            "section": mapping["section"],
            "targets": targets,
        })
    return assigned


def distribute_simple_fix_packages(output_root, extracted_root, advisory_text):
    if not advisory_text:
        return []

    mappings = [
        {"target_prefix": "AIX", **mapping}
        for mapping in parse_aix_advisory(advisory_text)
    ] + [
        {"target_prefix": "VIOS", **mapping}
        for mapping in parse_vios_advisory(advisory_text)
    ]
    assigned = []

    files = [
        path for path in extracted_root.rglob("*")
        if path.is_file()
    ]
    for mapping in mappings:
        fix = mapping["fix"]
        source = next(
            (path for path in files if path.name == fix),
            None,
        )
        if not source:
            continue

        target = f"{mapping['target_prefix']}_{mapping['level']}"
        target_dir = output_root / target
        target_dir.mkdir(parents=True, exist_ok=True)
        for candidate in (
            source,
            source.with_name(source.name + ".sig"),
            source.with_name(source.name + ".4Ksig"),
        ):
            if candidate.is_file():
                shutil.copy2(candidate, target_dir / candidate.name)

        assigned.append({
            "package": fix,
            "apar": None,
            "section": "FILESSET",
            "targets": [target],
        })
    return assigned


def distribute_generic_fix_archives(output_root, extracted_root, advisory_text):
    generic = parse_generic_fix_advisory(advisory_text) if advisory_text else {"AIX": [], "VIOS": []}
    assigned = []
    files = [path for path in extracted_root.rglob("*") if path.is_file()]

    for product in ("AIX", "VIOS"):
        for mapping in generic[product]:
            fix = mapping["fix"]
            source = next((path for path in files if path.name == fix), None)
            if not source:
                continue
            target = f"{product}_{mapping['level']}"
            target_dir = output_root / target
            target_dir.mkdir(parents=True, exist_ok=True)
            for candidate in (
                source,
                source.with_name(source.name + ".sig"),
                source.with_name(source.name + ".4Ksig"),
            ):
                if candidate.is_file():
                    shutil.copy2(candidate, target_dir / candidate.name)
            assigned.append({
                "package": fix,
                "apar": None,
                "section": "FIX",
                "targets": [target],
            })
    return assigned


def distribute_installp_archives(output_root, extracted_root, advisory_text):
    if not advisory_text:
        return []

    affected = parse_affected_products(advisory_text)
    targets = []
    if affected["AIX"]:
        targets.append("AIX_ALL")
    if affected["VIOS"]:
        targets.append("VIOS_ALL")
    if not targets:
        return []

    fixes = [
        fix for fix in parse_fix_table(advisory_text)
        if "installp" in fix.lower()
    ]
    files = [path for path in extracted_root.rglob("*") if path.is_file()]
    assigned = []
    for fix in fixes:
        source = next((path for path in files if path.name == fix), None)
        if not source:
            continue
        for target in targets:
            target_dir = output_root / target
            target_dir.mkdir(parents=True, exist_ok=True)
            for candidate in (
                source,
                source.with_name(source.name + ".sig"),
                source.with_name(source.name + ".4Ksig"),
            ):
                if candidate.is_file():
                    shutil.copy2(candidate, target_dir / candidate.name)
        assigned.append({
            "package": fix,
            "apar": None,
            "section": "INSTALLP",
            "targets": targets,
        })
    return assigned


def normalize_version(text):
    text = text.replace(" ", "")

    patterns = (
        r"(7200)[-_]?(?:TL)?0*([0-9]{1,2})[-_]?(?:SP)?0*([0-9]{1,2})",
        r"(7300)[-_]?(?:TL)?0*([0-9]{1,2})[-_]?(?:SP)?0*([0-9]{1,2})",
        r"(7100)[-_]?(?:TL)?0*([0-9]{1,2})[-_]?(?:SP)?0*([0-9]{1,2})",
    )
    for pattern in patterns:
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            release, tl, sp = match.groups()
            if int(tl) == 0:
                return None
            return f"{release}TL{int(tl):02d}SP{int(sp):02d}"

    explicit = re.search(
        r"\b((?:7100|7200|7300)TL\d{1,2}SP\d{1,2})\b",
        text,
        re.IGNORECASE,
    )
    if explicit:
        value = explicit.group(1).upper()
        return re.sub(
            r"(TL)(\d{1,2})(SP)(\d{1,2})",
            lambda m: f"{m.group(1)}{int(m.group(2)):02d}"
                      f"{m.group(3)}{int(m.group(4)):02d}",
            value,
        )
    return None


def classify_text(text, filename=""):
    versions = set()
    combined = filename + "\n" + text

    version = normalize_version(combined)
    if version:
        versions.add(version)

    prefix_patterns = (
        (r"(?:^|/)72([a-zA-Z]|[0-9])", "AIX_7.2"),
        (r"(?:^|/)73([a-zA-Z]|[0-9])", "AIX_7.3"),
        (r"(?:^|/)71([a-zA-Z]|[0-9])", "AIX_7.1"),
        (r"(?:^|/)61([a-zA-Z]|[0-9])", "AIX_6.1"),
        (r"(?:^|/)53([a-zA-Z]|[0-9])", "AIX_5.3"),
    )
    for pattern, label in prefix_patterns:
        if re.search(pattern, combined, re.IGNORECASE):
            versions.add(label)

    return sorted(versions)


def safe_destination(root, name):
    destination = (root / name).resolve()
    root = root.resolve()
    if destination != root and root not in destination.parents:
        raise ValueError(f"unsafe archive path: {name}")
    return destination


def extract_tar(archive, destination):
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, mode="r:*") as tar:
        for member in tar.getmembers():
            member_path = safe_destination(destination, member.name)
            if member.issym() or member.islnk() or member.isdev():
                raise ValueError(f"unsafe archive member: {member.name}")
            tar.extract(member, destination, filter="data")


def decompress_dot_z(source, destination):
    for executable in ("gzip", "uncompress"):
        if shutil.which(executable):
            command = [executable]
            if executable == "gzip":
                command.append("-dc")
            else:
                command.append("-c")
            command.append(str(source))
            with destination.open("wb") as output:
                result = subprocess.run(
                    command,
                    stdout=output,
                    stderr=subprocess.PIPE,
                    check=False,
                )
            if result.returncode == 0:
                return True
            destination.unlink(missing_ok=True)
    return False


def inspect_archive(archive, extract_root, advisory_text=None):
    classifications = set()
    classifications.update(classify_text("", archive.name))
    if advisory_text:
        classifications.update(classifications_from_advisory(advisory_text))
        classifications.update(classify_text(advisory_text, "advisory.asc"))

    if archive.name.lower().endswith(".tar"):
        try:
            extract_tar(archive, extract_root)
        except (tarfile.TarError, OSError, ValueError) as error:
            return sorted(classifications), f"not extracted: {error}"
    elif archive.name.lower().endswith(".tar.z"):
        with tempfile.TemporaryDirectory() as temporary:
            decompressed = Path(temporary) / "archive.tar"
            if not decompress_dot_z(archive, decompressed):
                return sorted(classifications), "not extracted: no .Z decompressor available"
            try:
                extract_tar(decompressed, extract_root)
            except (tarfile.TarError, OSError, ValueError) as error:
                return sorted(classifications), f"not extracted: {error}"
    else:
        return sorted(classifications), "downloaded; archive format not unpacked"

    for extracted in extract_root.rglob("*"):
        if not extracted.is_file():
            continue
        classifications.update(classify_text("", extracted.name))

        if extracted.name.lower().endswith(".tar"):
            try:
                nested_root = extracted.parent / (extracted.name + ".contents")
                extract_tar(extracted, nested_root)
                for nested in nested_root.rglob("*"):
                    if nested.is_file():
                        classifications.update(classify_text("", nested.name))
            except (tarfile.TarError, OSError, ValueError) as error:
                error = f"{error}; outer archive remains extracted"
        elif extracted.name.lower().endswith(".tar.z"):
            try:
                nested_root = extracted.parent / (extracted.name + ".contents")
                with tempfile.TemporaryDirectory() as temporary:
                    decompressed = Path(temporary) / "archive.tar"
                    if decompress_dot_z(extracted, decompressed):
                        extract_tar(decompressed, nested_root)
            except (tarfile.TarError, OSError, ValueError) as error:
                error = f"{error}; nested .tar.Z remains compressed"
        if extracted.suffix.lower() in (".txt", ".asc", ".readme"):
            try:
                text = extracted.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            classifications.update(classify_text(text, extracted.name))
    if advisory_text:
        authoritative = set(classifications_from_advisory(advisory_text))
        if authoritative:
            classifications = {
                classification
                for classification in classifications
                if not re.match(r"^(?:AIX|VIOS)_\d+\.\d+(?:\.\d+)?$", classification)
            }
            classifications.update(authoritative)
    return sorted(classifications), None


def find_embedded_advisory(extracted_root):
    for candidate in extracted_root.rglob("*"):
        if candidate.is_file() and candidate.name.lower() == "advisory.asc":
            try:
                return candidate.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
    return None


def download_file(url, destination, timeout):
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "aix-security-fetch/1.0"},
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        with destination.open("wb") as output:
            shutil.copyfileobj(response, output, length=CHUNK_SIZE)


def copy_download(archive, output_root, classifications):
    if archive.name.lower().endswith((".tar", ".tar.z")):
        return
    targets = classifications or {"UNCLASSIFIED"}
    for target in targets:
        target_dir = output_root / target
        target_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(archive, target_dir / archive.name)


def main(argv=None):
    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        parser.print_help()
        return 0

    args = parser.parse_args(argv)
    cutoff = datetime.now(timezone.utc) - timedelta(days=args.days)
    args.output.mkdir(parents=True, exist_ok=True)

    try:
        listing_html = fetch_text(args.url, args.timeout)
    except Exception as error:
        print(f"ERROR: unable to read directory: {error}", file=sys.stderr)
        return 1

    entries = parse_apache_listing(listing_html)
    matching = []
    if args.package:
        matching = find_package_entries(entries, args.package)
        matching = [
            entry for entry in matching
            if is_fix_archive(entry["name"])
            or entry["name"].lower().endswith(".asc")
        ]
        matching = [
            entry for entry in matching
            if entry["name"].lower().endswith((".tar", ".tar.z"))
        ]
    else:
        for entry in entries:
            modified = entry["modified"]
            if modified is not None and modified.tzinfo is None:
                modified = modified.replace(tzinfo=timezone.utc)
            if modified is not None and modified < cutoff:
                continue
            if args.include_all or is_fix_archive(entry["name"]):
                matching.append(entry)

    if args.dry_run:
        print("Matching files:")
        for entry in matching:
            modified = entry["modified"]
            date_text = modified.isoformat() if modified else "unknown"
            print(f"{date_text}\t{entry['name']}")
        print(f"Total: {len(matching)}")
        return 0

    manifest = {
        "source": args.url,
        "days": args.days,
        "package": args.package,
        "cutoff": cutoff.isoformat(),
        "files": [],
    }

    downloads = Path("downloads")
    extracts = Path("extracted")
    downloads.mkdir(parents=True, exist_ok=True)
    extracts.mkdir(parents=True, exist_ok=True)

    processed = 0
    for entry in matching:
        name = Path(entry["href"]).name
        if not name or name in (".", ".."):
            continue
        is_fix = is_fix_archive(name)
        package_manifest_name = manifest_name_for_package(name, name) if is_fix else None
        existing_manifest = (
            find_existing_manifest(package_manifest_name, args.output)
            if package_manifest_name
            else None
        )
        if existing_manifest is not None:
            print(f"{name}: skipped (manifest exists: {existing_manifest})")
            manifest["files"].append({
                "name": name,
                "status": "skipped",
                "manifest": str(existing_manifest),
            })
            continue
        source_url = urllib.parse.urljoin(args.url, entry["href"])
        archive = downloads / name
        try:
            download_file(source_url, archive, args.timeout)
        except Exception as error:
            print(f"ERROR: download failed for {name}: {error}", file=sys.stderr)
            manifest["files"].append({
                "name": name,
                "status": "download_failed",
                "error": str(error),
            })
            continue

        advisory_text = None
        advisory_name = advisory_name_for_archive(name)
        if advisory_name:
            advisory_url = urllib.parse.urljoin(args.url, advisory_name)
            try:
                advisory_text = fetch_text(advisory_url, args.timeout)
                if not parse_aix_advisory(advisory_text) and not parse_generic_fix_advisory(advisory_text)["AIX"]:
                    advisory_text = None
                else:
                    advisory_file = downloads / advisory_name
                    advisory_file.write_text(advisory_text, encoding="utf-8")
            except Exception as error:
                print(
                    f"WARNING: advisory unavailable for {name}: {advisory_name}: {error}",
                    file=sys.stderr,
                )

        archive_extract = extracts / name
        classifications, error = inspect_archive(
            archive,
            archive_extract,
            advisory_text,
        )
        advisory_source = advisory_name if advisory_text is not None else None
        if advisory_text is None:
            embedded_advisory = find_embedded_advisory(archive_extract)
            if embedded_advisory:
                advisory_text = embedded_advisory
                advisory_source = "Advisory.asc (inside tar)"
                classifications, error = inspect_archive(
                    archive,
                    archive_extract,
                    advisory_text,
                )
                (downloads / "Advisory.asc").write_text(
                    advisory_text,
                    encoding="utf-8",
                )
        copy_download(archive, args.output, classifications)
        package_mappings = distribute_aggregate_packages(
            args.output,
            archive_extract,
            advisory_text,
        )
        package_mappings += distribute_simple_fix_packages(
            Path("installp"),
            archive_extract,
            advisory_text,
        )
        package_mappings += distribute_generic_fix_archives(
            Path("aix_security_fixes"),
            archive_extract,
            advisory_text,
        )
        package_mappings += distribute_installp_archives(
            Path("installp"),
            archive_extract,
            advisory_text,
        )
        file_record = {
            "name": name,
            "url": source_url,
            "modified": entry["modified"].isoformat() if entry["modified"] else None,
            "classifications": classifications,
            "advisory": advisory_source,
            "aix_mappings": parse_aix_advisory(advisory_text) if advisory_text else [],
            "advisory_levels": parse_advisory_levels(advisory_text) if advisory_text else {
                "AIX": [],
                "VIOS": [],
            },
            "package_mappings": package_mappings,
            "status": "downloaded",
            "error": error,
        }
        manifest["files"].append(file_record)
        package_manifest = {
            "source": args.url,
            "days": args.days,
            "package": args.package,
            "cutoff": cutoff.isoformat(),
            "files": [file_record],
        }
        package_manifest_dir = manifest_directory_for_package(
            package_mappings,
            args.output,
            archive_extract,
        )
        write_manifest(package_manifest_dir, package_manifest_name, package_manifest)
        processed += 1
        print(f"{name}: {', '.join(sorted(classifications)) or 'UNCLASSIFIED'}")

    if args.package:
        archive_name = matching[0]["name"] if matching else None
        manifest_name = manifest_name_for_package(args.package, archive_name)
        existing_manifest = find_existing_manifest(manifest_name, args.output)
        if processed == 0 and existing_manifest is not None:
            print(f"Processed 0 file(s). Manifest: {existing_manifest}")
            return 0
        manifest_dir = manifest_directory_for_package(
            package_mappings if processed else [],
            args.output,
            archive_extract if processed else Path("."),
        )
    else:
        manifest_name = "manifest.json"
        manifest_dir = args.output
    manifest_path = write_manifest(manifest_dir, manifest_name, manifest)
    print(f"Processed {processed} file(s). Manifest: {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
