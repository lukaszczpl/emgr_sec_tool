#!/usr/bin/env python3
"""Download and classify recent AIX security fixes."""

import argparse
import html
import json
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path


DEFAULT_URL = "https://aix.software.ibm.com/aix/efixes/security/"
CHUNK_SIZE = 1024 * 1024
MANDATORY_FIXES_FILE = "mandatory_fixes.cfg"

_LISTING_PATTERN = re.compile(
    r'href="([^"]+)"[^>]*>([^<]+)</a>\s+'
    r'(\d{4}-\d{2}-\d{2}[^\s<]*(?:\s+\d{2}:\d{2})?)',
    re.IGNORECASE,
)
_ISO_DATE_PREFIX = re.compile(r"^\d{4}-\d{2}-\d{2}")
_VERSION_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"(7200)[-_]?(?:TL)?0*([0-9]{1,2})[-_]?(?:SP)?0*([0-9]{1,2})",
        r"(7300)[-_]?(?:TL)?0*([0-9]{1,2})[-_]?(?:SP)?0*([0-9]{1,2})",
        r"(7100)[-_]?(?:TL)?0*([0-9]{1,2})[-_]?(?:SP)?0*([0-9]{1,2})",
    )
)
_EXPLICIT_VERSION_PATTERN = re.compile(
    r"\b((?:7100|7200|7300)TL\d{1,2}SP\d{1,2})\b", re.IGNORECASE
)
_VERSION_PARTS_PATTERN = re.compile(r"(TL)(\d{1,2})(SP)(\d{1,2})")
_PREFIX_PATTERNS = tuple(
    (re.compile(pattern, re.IGNORECASE), label)
    for pattern, label in (
        (r"(?:^|/)72([a-zA-Z]|[0-9])", "AIX_7.2"),
        (r"(?:^|/)73([a-zA-Z]|[0-9])", "AIX_7.3"),
        (r"(?:^|/)71([a-zA-Z]|[0-9])", "AIX_7.1"),
        (r"(?:^|/)61([a-zA-Z]|[0-9])", "AIX_6.1"),
        (r"(?:^|/)53([a-zA-Z]|[0-9])", "AIX_5.3"),
    )
)
_AIX_LEVEL_PATTERN = re.compile(r"(?<![\d.])(7\.[123]\.\d+)(?:\.\d+)?(?![\d.])")
_VIOS_LEVEL_PATTERN = re.compile(r"(?<!\d)(4\.1\.\d+)(?:\.\d+)?(?!\d)")
_APAR_PATTERN = re.compile(r"(IJ\d{5}|IZ\d{5})", re.IGNORECASE)
_AUTHORITATIVE_CLASSIFICATION_PATTERN = re.compile(
    r"^(?:AIX|VIOS)_\d+\.\d+(?:\.\d+)?$"
)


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
        default=Path("emgr"),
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
        "--filter",
        action="append",
        metavar="PRODUCT",
        help=(
            "Only unpack and distribute packages for the selected product "
            "(AIX or VIOS). Repeat or comma-separate to select both."
        ),
    )
    parser.add_argument(
        "--aggregate", "--latest", "--agregate", "--lastest",
        dest="aggregate",
        action="store_true",
        help=(
            "Create AIX7.2_Latest, AIX7.3_Latest and VIOS4_Latest directories "
            "in installp and emgr from the highest version directories and "
            "aggregate directories."
        ),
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


def parse_product_filter(values):
    if not values:
        return None
    selected = set()
    for value in values:
        for part in value.split(","):
            product = part.strip().upper()
            if not product:
                continue
            if product not in ("AIX", "VIOS"):
                raise ValueError(f"unsupported product filter: {part.strip()}")
            selected.add(product)
    return selected or None


_AIX_VERSION_CLASSIFICATION_PATTERN = re.compile(
    r"^(?:7100|7200|7300)TL\d{2}SP\d{2}$"
)


def classification_matches_filter(classification, product_filter):
    if not product_filter:
        return True
    if _AIX_VERSION_CLASSIFICATION_PATTERN.match(classification):
        return "AIX" in product_filter
    prefix = classification.split("_", 1)[0].upper()
    return prefix in product_filter


def _nested_archive_relevant(archive, parsed_advisory, product_filter):
    if not product_filter or not parsed_advisory:
        return True
    mappings_by_apar = {
        item["apar"]: item for item in parsed_advisory.get("apar_mappings", [])
    }
    if not mappings_by_apar:
        return True
    try:
        with tarfile.open(archive, mode="r:*") as tar:
            names = tar.getnames()
    except (tarfile.TarError, OSError):
        return True
    found_apar = False
    for name in names:
        if name.lower().endswith((".tar", ".tar.z")):
            return True
        match = _APAR_PATTERN.search(name)
        if not match:
            continue
        found_apar = True
        mapping = mappings_by_apar.get(match.group(1).upper())
        if not mapping:
            return True
        if "AIX" in product_filter and mapping.get("aix"):
            return True
        if "VIOS" in product_filter and mapping.get("vios"):
            return True
    return not found_apar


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
    for match in _LISTING_PATTERN.finditer(html_text):
        href = html.unescape(match.group(1))
        name = html.unescape(match.group(2)).strip()
        date_text = html.unescape(match.group(3)).strip()
        if not href or href.startswith("?") or href in ("../", "/"):
            continue
        modified = None
        if _ISO_DATE_PREFIX.match(date_text):
            try:
                modified = datetime.strptime(date_text, "%Y-%m-%d %H:%M")
            except ValueError:
                modified = None
        else:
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
    requested = package_stem(package.strip().strip("/")).lower()
    prefix = requested + "."
    matches = []
    for entry in entries:
        if package_stem(entry["name"]).lower() == requested:
            matches.append(entry)
        elif entry["name"].lower().startswith(prefix):
            matches.append(entry)
    return matches


def load_mandatory_fixes(path=None):
    if path is None:
        path = Path(MANDATORY_FIXES_FILE)
    if not path.is_file():
        return []
    packages = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        for part in line.split(","):
            name = part.strip()
            if name and name not in packages:
                packages.append(name)
    return packages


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
    for directory in (output_root, Path("emgr"), Path("installp")):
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


def _index_extracted_files(extracted_root):
    index = {}
    for path in extracted_root.rglob("*"):
        if path.is_file():
            index.setdefault(path.name, path)
    return index


def manifest_directory_for_package(
    package_mappings, output_root, extracted_root, file_index=None
):
    if file_index is None:
        file_index = _index_extracted_files(extracted_root)
    epkg_present = any(name.lower().endswith(".epkg.z") for name in file_index)
    rte_present = any(".rte." in name.lower() for name in file_index)
    sections = {
        mapping.get("section")
        for mapping in package_mappings
        if isinstance(mapping, dict)
    }

    if epkg_present:
        return Path("emgr")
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


def _product_for_level(level, header_product):
    if re.fullmatch(r"4\.1\.\d+", level):
        return "VIOS"
    if re.fullmatch(r"7\.\d+\.\d+(?:\.\d+)?", level):
        return "AIX"
    return header_product


def _parse_level_fix_tables(text):
    tables = {"AIX": [], "VIOS": []}
    in_table = False
    header_product = None
    table_rows = 0
    for line in text.splitlines():
        stripped = line.strip()
        header = re.match(
            r"^(AIX|VIOS)\s+Level\s+Fix\b", stripped, re.IGNORECASE
        )
        if header:
            in_table = True
            header_product = header.group(1).upper()
            table_rows = 0
            continue
        if not in_table:
            continue
        if re.match(r"^[-=]+$", stripped):
            continue
        if not stripped:
            if table_rows:
                in_table = False
            continue
        match = re.match(r"^(\d+(?:\.\d+){2,})(?:\.x)?\s+(\S+)", stripped)
        if match:
            level, fix = match.groups()
            product = _product_for_level(level, header_product)
            tables[product].append({"level": level, "fix": fix})
            table_rows += 1
        elif table_rows:
            in_table = False
    return tables


def parse_aix_advisory(text):
    return _parse_level_fix_tables(text)["AIX"]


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
        match = re.match(
            r"^((?:\d+(?:\.\d+)*)(?:\s*,\s*\d+(?:\.\d+)*)*)\s+(\S+\.(?:tar\.Z|epkg\.Z|rte))\b",
            stripped,
        )
        if match:
            levels_text, fix = match.groups()
            for level in re.findall(r"\d+(?:\.\d+)*", levels_text):
                product = _product_for_level(level, current_product)
                mappings[product].append({
                    "level": level,
                    "fix": fix,
                })
    return mappings


def parse_affected_products(text):
    affected = {"AIX": [], "VIOS": []}
    in_section = False
    current_product = None
    for line in text.splitlines():
        stripped = line.strip()
        if re.match(r"^AFFECTED PRODUCTS AND VERSIONS:", stripped, re.IGNORECASE):
            in_section = True
            continue
        if not in_section:
            continue
        if not stripped:
            continue
        match = re.match(r"^(AIX|VIOS)\s+(.+)$", stripped, re.IGNORECASE)
        if match:
            product, versions = match.groups()
            current_product = product.upper()
            for version in re.findall(r"\d+\.\d+", versions):
                if version not in affected[current_product]:
                    affected[current_product].append(version)
            continue
        if current_product and re.fullmatch(r"[\d.,\s]+", stripped):
            for version in re.findall(r"\d+\.\d+", stripped):
                if version not in affected[current_product]:
                    affected[current_product].append(version)
            continue
        if affected["AIX"] or affected["VIOS"]:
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
    return _parse_level_fix_tables(text)["VIOS"]


def parse_advisory_levels(text):
    return {
        "AIX": sorted(set(_AIX_LEVEL_PATTERN.findall(text))),
        "VIOS": sorted(set(_VIOS_LEVEL_PATTERN.findall(text))),
    }


def _parse_advisory(text):
    if not text:
        return {
            "aix": [],
            "vios": [],
            "generic": {"AIX": [], "VIOS": []},
            "levels": {"AIX": [], "VIOS": []},
            "affected": {"AIX": [], "VIOS": []},
            "fix_table": [],
            "apar_mappings": [],
        }
    parsed = {
        "aix": parse_aix_advisory(text),
        "vios": parse_vios_advisory(text),
        "generic": parse_generic_fix_advisory(text),
        "levels": parse_advisory_levels(text),
        "affected": parse_affected_products(text),
        "fix_table": parse_fix_table(text),
        "apar_mappings": parse_apar_package_mappings(text),
    }
    affected = parsed["affected"]
    if affected["AIX"] or affected["VIOS"]:
        if not affected["AIX"]:
            parsed["aix"] = []
            parsed["generic"]["AIX"] = []
            parsed["levels"]["AIX"] = []
        if not affected["VIOS"]:
            parsed["vios"] = []
            parsed["generic"]["VIOS"] = []
            parsed["levels"]["VIOS"] = []
        for item in parsed["apar_mappings"]:
            if not affected["AIX"]:
                item["aix"] = []
            if not affected["VIOS"]:
                item["vios"] = []
        parsed["apar_mappings"] = [
            item
            for item in parsed["apar_mappings"]
            if item["aix"] or item["vios"]
        ]
    return parsed


def _classifications_from_parsed_advisory(parsed):
    classifications = {
        f"AIX_{mapping['level']}" for mapping in parsed["aix"]
    }
    for mapping in parsed["generic"]["AIX"]:
        classifications.add(f"AIX_{mapping['level']}")
    for mapping in parsed["generic"]["VIOS"]:
        classifications.add(f"VIOS_{mapping['level']}")
    classifications.update(f"AIX_{level}" for level in parsed["levels"]["AIX"])
    classifications.update(f"VIOS_{level}" for level in parsed["levels"]["VIOS"])
    if not classifications:
        if parsed["affected"]["AIX"]:
            classifications.add("AIX_ALL")
        if parsed["affected"]["VIOS"]:
            classifications.add("VIOS_ALL")
    return sorted(classifications)


def classifications_from_advisory(text):
    return _classifications_from_parsed_advisory(_parse_advisory(text))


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


def distribute_aggregate_packages(
    output_root, extracted_root, advisory_text, file_index=None,
    parsed_advisory=None, product_filter=None,
):
    if not advisory_text:
        return []

    if parsed_advisory is None:
        parsed_advisory = _parse_advisory(advisory_text)
    mappings_by_apar = {
        item["apar"]: item for item in parsed_advisory["apar_mappings"]
    }
    if file_index is None:
        file_index = _index_extracted_files(extracted_root)
    assigned = []
    for package in file_index.values():
        if not package.name.lower().endswith(".epkg.z"):
            continue

        apar_match = _APAR_PATTERN.search(package.name)
        if not apar_match:
            continue
        apar = apar_match.group(1).upper()
        mapping = mappings_by_apar.get(apar)
        if not mapping:
            continue

        targets = [
            f"AIX_{level}" for level in mapping["aix"]
        ] + [
            f"VIOS_{level}" for level in mapping["vios"]
        ]
        if product_filter:
            targets = [
                target for target in targets
                if classification_matches_filter(target, product_filter)
            ]
        if not targets:
            continue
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


def distribute_simple_fix_packages(
    output_root, extracted_root, advisory_text, file_index=None,
    parsed_advisory=None, product_filter=None,
):
    if not advisory_text:
        return []

    if parsed_advisory is None:
        parsed_advisory = _parse_advisory(advisory_text)
    mappings = [
        {"target_prefix": "AIX", **mapping}
        for mapping in parsed_advisory["aix"]
    ] + [
        {"target_prefix": "VIOS", **mapping}
        for mapping in parsed_advisory["vios"]
    ]
    assigned = []

    if file_index is None:
        file_index = _index_extracted_files(extracted_root)
    for mapping in mappings:
        if product_filter and mapping["target_prefix"] not in product_filter:
            continue
        fix = mapping["fix"]
        source = file_index.get(fix)
        if not source:
            continue

        target = f"{mapping['target_prefix']}_{mapping['level']}"
        if fix.lower().endswith(".epkg.z") and output_root.name == "installp":
            target_root = output_root.parent / "emgr"
        else:
            target_root = output_root
        target_dir = target_root / target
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


def distribute_generic_fix_archives(
    output_root, extracted_root, advisory_text, file_index=None,
    parsed_advisory=None, product_filter=None,
):
    if parsed_advisory is None:
        parsed_advisory = _parse_advisory(advisory_text)
    generic = parsed_advisory["generic"]
    assigned = []
    if file_index is None:
        file_index = _index_extracted_files(extracted_root)

    for product in ("AIX", "VIOS"):
        if product_filter and product not in product_filter:
            continue
        for mapping in generic[product]:
            fix = mapping["fix"]
            source = file_index.get(fix)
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


def distribute_installp_archives(
    output_root, extracted_root, advisory_text, file_index=None,
    parsed_advisory=None, product_filter=None,
):
    if not advisory_text:
        return []

    if parsed_advisory is None:
        parsed_advisory = _parse_advisory(advisory_text)
    affected = parsed_advisory["affected"]
    targets = []
    if affected["AIX"]:
        targets.append("AIX_ALL")
    if affected["VIOS"]:
        targets.append("VIOS_ALL")
    if product_filter:
        targets = [
            target for target in targets
            if classification_matches_filter(target, product_filter)
        ]
    if not targets:
        return []

    fixes = [
        fix for fix in parsed_advisory["fix_table"]
        if "installp" in fix.lower()
    ]
    if file_index is None:
        file_index = _index_extracted_files(extracted_root)
    assigned = []
    for fix in fixes:
        source = file_index.get(fix)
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

    for pattern in _VERSION_PATTERNS:
        match = pattern.search(text)
        if match:
            release, tl, sp = match.groups()
            if int(tl) == 0:
                return None
            return f"{release}TL{int(tl):02d}SP{int(sp):02d}"

    explicit = _EXPLICIT_VERSION_PATTERN.search(text)
    if explicit:
        value = explicit.group(1).upper()
        return _VERSION_PARTS_PATTERN.sub(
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

    for pattern, label in _PREFIX_PATTERNS:
        if pattern.search(combined):
            versions.add(label)

    return sorted(versions)


def safe_destination(root, name, resolved_root=None):
    destination = (root / name).resolve()
    if resolved_root is None:
        resolved_root = root.resolve()
    if destination != resolved_root and resolved_root not in destination.parents:
        raise ValueError(f"unsafe archive path: {name}")
    return destination


def extract_tar(archive, destination):
    destination.mkdir(parents=True, exist_ok=True)
    resolved_destination = destination.resolve()
    with tarfile.open(archive, mode="r:*") as tar:
        for member in tar:
            safe_destination(destination, member.name, resolved_destination)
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


def extract_archive(archive, extract_root, product_filter=None, parsed_advisory=None):
    if archive.name.lower().endswith(".tar"):
        try:
            extract_tar(archive, extract_root)
        except (tarfile.TarError, OSError, ValueError) as error:
            return f"not extracted: {error}"
    elif archive.name.lower().endswith(".tar.z"):
        with tempfile.TemporaryDirectory() as temporary:
            decompressed = Path(temporary) / "archive.tar"
            if not decompress_dot_z(archive, decompressed):
                return "not extracted: no .Z decompressor available"
            try:
                extract_tar(decompressed, extract_root)
            except (tarfile.TarError, OSError, ValueError) as error:
                return f"not extracted: {error}"
    else:
        return "downloaded; archive format not unpacked"

    pending = list(extract_root.rglob("*"))
    nested_errors = []
    index = 0
    while index < len(pending):
        extracted = pending[index]
        index += 1
        if not extracted.is_file():
            continue
        nested_root = None
        if extracted.name.lower().endswith(".tar"):
            if not _nested_archive_relevant(
                extracted, parsed_advisory, product_filter
            ):
                continue
            try:
                nested_root = extracted.parent / (extracted.name + ".contents")
                extract_tar(extracted, nested_root)
            except (tarfile.TarError, OSError, ValueError) as nested_error:
                nested_errors.append(
                    f"{extracted.name}: {nested_error}; "
                    "outer archive remains extracted"
                )
        elif extracted.name.lower().endswith(".tar.z"):
            try:
                with tempfile.TemporaryDirectory() as temporary:
                    decompressed = Path(temporary) / "archive.tar"
                    if decompress_dot_z(extracted, decompressed):
                        if not _nested_archive_relevant(
                            decompressed, parsed_advisory, product_filter
                        ):
                            continue
                        nested_root = extracted.parent / (
                            extracted.name + ".contents"
                        )
                        extract_tar(decompressed, nested_root)
                    else:
                        nested_errors.append(
                            f"{extracted.name}: no .Z decompressor available; "
                            "nested .tar.Z remains compressed"
                        )
            except (tarfile.TarError, OSError, ValueError) as nested_error:
                nested_errors.append(
                    f"{extracted.name}: {nested_error}; "
                    "nested .tar.Z remains compressed"
                )
        if nested_root is not None and nested_root.is_dir():
            pending.extend(nested_root.rglob("*"))
    if nested_errors:
        return "not extracted: " + "; ".join(nested_errors)
    return None


def classify_extracted_archive(
    archive, extract_root, advisory_text=None, parsed_advisory=None,
    product_filter=None,
):
    classifications = set(classify_text("", archive.name))
    if parsed_advisory is None:
        parsed_advisory = _parse_advisory(advisory_text)
    if advisory_text:
        classifications.update(
            _classifications_from_parsed_advisory(parsed_advisory)
        )
        classifications.update(classify_text(advisory_text, "advisory.asc"))

    for extracted in extract_root.rglob("*"):
        if not extracted.is_file():
            continue
        classifications.update(classify_text("", extracted.name))
        if extracted.suffix.lower() in (".txt", ".asc", ".readme"):
            try:
                text = extracted.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            classifications.update(classify_text(text, extracted.name))

    if advisory_text:
        authoritative = set(
            _classifications_from_parsed_advisory(parsed_advisory)
        )
        if authoritative:
            classifications = {
                classification
                for classification in classifications
                if not _AUTHORITATIVE_CLASSIFICATION_PATTERN.match(classification)
            }
            classifications.update(authoritative)
    if product_filter:
        classifications = {
            classification
            for classification in classifications
            if classification_matches_filter(classification, product_filter)
        }
    return sorted(classifications)


def inspect_archive(archive, extract_root, advisory_text=None, product_filter=None):
    classifications = set(classify_text("", archive.name))
    parsed_advisory = _parse_advisory(advisory_text)
    if advisory_text:
        classifications.update(
            _classifications_from_parsed_advisory(parsed_advisory)
        )
        classifications.update(classify_text(advisory_text, "advisory.asc"))

    error = extract_archive(
        archive, extract_root, product_filter, parsed_advisory
    )
    if error is not None and not extract_root.is_dir():
        if product_filter:
            classifications = {
                classification
                for classification in classifications
                if classification_matches_filter(classification, product_filter)
            }
        return sorted(classifications), error
    return classify_extracted_archive(
        archive, extract_root, advisory_text, parsed_advisory, product_filter
    ), error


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


def _version_key(name):
    return tuple(int(part) for part in re.findall(r"\d+", name))


def _copy_missing_files(source_dir, target_dir):
    if not source_dir.is_dir():
        return 0
    target_dir.mkdir(parents=True, exist_ok=True)
    copied = 0
    for source in sorted(source_dir.iterdir()):
        if not source.is_file():
            continue
        lower = source.name.lower()
        if lower.startswith("manifest"):
            continue
        if lower.endswith((".sig", ".4ksig")):
            continue
        destination = target_dir / source.name
        if destination.exists():
            continue
        shutil.copy2(source, destination)
        copied += 1
    return copied


def _package_version_identity(name):
    lower = name.lower()
    stem = name
    for suffix in (".tar.z", ".tar", ".epkg.z"):
        if lower.endswith(suffix):
            stem = name[:-len(suffix)]
            break
    match = re.match(r"^(.*?)[._-]?(\d+(?:\.\d+)+)$", stem)
    if not match:
        return None
    base, version = match.groups()
    parts = version.split(".")
    branch = ".".join(parts[:2])
    return base, branch, tuple(int(part) for part in parts)


_BFF_MAGIC = (0x09006BEA, 0x09006FEA)
_BFF_VRMF_RE = re.compile(r"\b(\d+\.\d+\.\d+\.\d+)\b")
_BFF_FILESET_RE = re.compile(
    r"^([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)\s+(\d+\.\d+\.\d+\.\d+)",
    re.MULTILINE,
)
_BFF_LPP_HEADER_RE = re.compile(
    r"^\s*\d+\s+[RUru]\s+[ISBisb]\s+(\S+)", re.MULTILINE
)
_BFF_VALID_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.\-]*$")


def is_bff_file(path):
    try:
        with path.open("rb") as handle:
            data = handle.read(4)
    except OSError:
        return False
    if len(data) < 4:
        return False
    return struct.unpack(">I", data)[0] in _BFF_MAGIC


def _bff_text_blocks(data, min_len=12):
    pattern = re.compile(
        rb"[\x09\x0a\x0d\x20-\x7e]{" + str(min_len).encode() + rb",}"
    )
    return [
        match.group().decode("ascii", errors="ignore")
        for match in pattern.finditer(data)
    ]


def _parse_bff_lpp(text):
    package = None
    vrmf = None
    match = _BFF_LPP_HEADER_RE.search(text)
    if match:
        package = match.group(1)
        line = text[match.start():match.start() + 200].split("\n")[0]
        version_match = _BFF_VRMF_RE.search(line)
        if version_match:
            vrmf = version_match.group(1)
        else:
            version_match = _BFF_VRMF_RE.search(package)
            if version_match:
                vrmf = version_match.group(1)
    if package and not _BFF_VALID_NAME_RE.match(package):
        package = None
    for fileset_match in _BFF_FILESET_RE.finditer(text):
        fileset_name, fileset_vrmf = fileset_match.groups()
        if not _BFF_VALID_NAME_RE.match(fileset_name):
            continue
        if vrmf is None:
            vrmf = fileset_vrmf
        if package is None:
            package = fileset_name
    return package, vrmf


def get_bff_info(path):
    try:
        with path.open("rb") as handle:
            raw = handle.read(256 * 1024)
    except OSError:
        return None
    candidates = []
    for block in _bff_text_blocks(raw):
        if not _BFF_VRMF_RE.search(block):
            continue
        has_header = bool(_BFF_LPP_HEADER_RE.search(block))
        has_fileset = bool(_BFF_FILESET_RE.search(block))
        if not (has_header or has_fileset):
            continue
        score = (2 if has_header else 0) + (1 if has_fileset else 0)
        candidates.append((score, block))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    package, vrmf = _parse_bff_lpp(candidates[0][1])
    if not package or not vrmf:
        return None
    return {"package": package, "vrmf": vrmf}


def _bff_standard_name(path, fallback_vrmf=None):
    info = get_bff_info(path)
    if info:
        return f"{info['package']}.{info['vrmf']}"
    if fallback_vrmf:
        return f"{path.name}.{fallback_vrmf}"
    return None


def _archive_vrmf(archive):
    match = re.search(r"(\d+\.\d+\.\d+\.\d+)", archive.name)
    return match.group(1) if match else None


def _unpack_bff_tar(archive, target_dir):
    extracted = 0
    fallback_vrmf = _archive_vrmf(archive)
    with tempfile.TemporaryDirectory() as temporary:
        temp_root = Path(temporary)
        try:
            extract_tar(archive, temp_root)
        except (tarfile.TarError, OSError, ValueError):
            return 0
        for candidate in sorted(temp_root.rglob("*")):
            if not candidate.is_file() or not is_bff_file(candidate):
                continue
            name = _bff_standard_name(candidate, fallback_vrmf) or candidate.name
            destination = target_dir / name
            if not destination.exists():
                shutil.copy2(candidate, destination)
                extracted += 1
    return extracted


def _normalize_bff_names(directory):
    renamed = 0
    for path in sorted(directory.iterdir()):
        if not path.is_file() or not is_bff_file(path):
            continue
        name = _bff_standard_name(path)
        if not name or name == path.name:
            continue
        destination = directory / name
        if destination.exists():
            path.unlink()
        else:
            path.rename(destination)
        renamed += 1
    return renamed


def _prune_older_versions(directory):
    if not directory.is_dir():
        return 0
    newest = {}
    for path in directory.iterdir():
        if not path.is_file():
            continue
        identity = _package_version_identity(path.name)
        if identity is None:
            continue
        base, branch, version = identity
        key = (base, branch)
        current = newest.get(key)
        if current is None or version > current[0]:
            newest[key] = (version, path)
    keep = {path for _, path in newest.values()}
    removed = 0
    for path in list(directory.iterdir()):
        if not path.is_file():
            continue
        if _package_version_identity(path.name) is None:
            continue
        if path not in keep:
            path.unlink()
            removed += 1
    return removed


def aggregate_latest_directories(base_dirs, product_filter=None):
    groups = (
        ("AIX", "7.2", "AIX7.2_Latest", ("AIX_ALL", "AIX_7.2")),
        ("AIX", "7.3", "AIX7.3_Latest", ("AIX_ALL", "AIX_7.2", "AIX_7.3")),
        ("VIOS", "4", "VIOS4_Latest", ("VIOS_ALL", "VIOS_4.1")),
    )
    created = []
    for base in base_dirs:
        if not base.is_dir():
            continue
        for product, major, target_name, aggregate_names in groups:
            if product_filter and product not in product_filter:
                continue
            prefix = f"{product}_{major}"
            candidates = [
                directory
                for directory in base.iterdir()
                if directory.is_dir()
                and directory.name.startswith(prefix)
                and re.fullmatch(
                    r"\.\d+(?:\.\d+)*", directory.name[len(prefix):]
                )
            ]
            if not candidates:
                continue
            highest = max(candidates, key=lambda directory: _version_key(directory.name))
            target_dir = base / target_name
            staging_dir = base / (target_name + ".staging")
            backup_dir = base / (target_name + ".backup")
            if staging_dir.exists():
                shutil.rmtree(staging_dir)
            if backup_dir.exists():
                shutil.rmtree(backup_dir)
            staging_dir.mkdir(parents=True, exist_ok=True)
            try:
                _copy_missing_files(highest, staging_dir)
                for aggregate_name in aggregate_names:
                    _copy_missing_files(base / aggregate_name, staging_dir)
                for archive in sorted(staging_dir.glob("*.tar")):
                    if _unpack_bff_tar(archive, staging_dir):
                        archive.unlink()
                _normalize_bff_names(staging_dir)
                _prune_older_versions(staging_dir)
                try:
                    if target_dir.exists():
                        target_dir.rename(backup_dir)
                    try:
                        staging_dir.rename(target_dir)
                    except OSError:
                        if backup_dir.exists() and not target_dir.exists():
                            backup_dir.rename(target_dir)
                        raise
                    if backup_dir.exists():
                        shutil.rmtree(backup_dir)
                except PermissionError:
                    if target_dir.exists():
                        for child in list(target_dir.iterdir()):
                            if child.is_dir():
                                shutil.rmtree(child)
                            else:
                                child.unlink()
                    else:
                        target_dir.mkdir(parents=True, exist_ok=True)
                    for child in list(staging_dir.iterdir()):
                        shutil.move(str(child), str(target_dir / child.name))
                    shutil.rmtree(staging_dir)
            except Exception:
                if staging_dir.exists():
                    shutil.rmtree(staging_dir)
                raise
            created.append(target_dir)
    return created


def cleanup_old_entries(directory, max_age_seconds=86400):
    if not directory.is_dir():
        return 0
    cutoff = time.time() - max_age_seconds
    removed = 0
    for entry in list(directory.iterdir()):
        try:
            if entry.stat().st_mtime < cutoff:
                if entry.is_dir() and not entry.is_symlink():
                    shutil.rmtree(entry)
                else:
                    entry.unlink()
                removed += 1
                continue
        except OSError:
            continue
        if entry.is_dir() and not entry.is_symlink():
            for child in sorted(entry.rglob("*"), reverse=True):
                try:
                    if child.is_file() and child.stat().st_mtime < cutoff:
                        child.unlink()
                        removed += 1
                except OSError:
                    continue
            for child in sorted(entry.rglob("*"), reverse=True):
                if child.is_dir():
                    try:
                        child.rmdir()
                    except OSError:
                        pass
    return removed


def main(argv=None):
    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        parser.print_help()
        return 0

    args = parser.parse_args(argv)
    try:
        product_filter = parse_product_filter(args.filter)
    except ValueError as error:
        parser.error(str(error))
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
        matching = [
            entry for entry in find_package_entries(entries, args.package)
            if entry["name"].lower().endswith((".tar", ".tar.z"))
        ]
    else:
        seen = set()
        for package in load_mandatory_fixes():
            for entry in find_package_entries(entries, package):
                if not entry["name"].lower().endswith((".tar", ".tar.z")):
                    continue
                if entry["name"] in seen:
                    continue
                seen.add(entry["name"])
                matching.append(entry)
        for entry in entries:
            modified = entry["modified"]
            if modified is not None and modified.tzinfo is None:
                modified = modified.replace(tzinfo=timezone.utc)
            if modified is not None and modified < cutoff:
                continue
            if args.include_all or is_fix_archive(entry["name"]):
                if entry["name"] in seen:
                    continue
                seen.add(entry["name"])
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
    cleanup_old_entries(downloads)
    cleanup_old_entries(extracts)
    downloads.mkdir(parents=True, exist_ok=True)
    extracts.mkdir(parents=True, exist_ok=True)

    processed = 0
    for entry in matching:
        name = Path(entry["href"]).name
        if not name or name in (".", ".."):
            continue
        is_fix = is_fix_archive(name)
        package_manifest_name = (
            manifest_name_for_package(name, name)
            if is_fix or name.lower().endswith((".tar", ".tar.z"))
            else None
        )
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
        parsed_advisory = _parse_advisory(None)
        advisory_name = advisory_name_for_archive(name)
        if advisory_name:
            advisory_url = urllib.parse.urljoin(args.url, advisory_name)
            try:
                candidate_advisory = fetch_text(advisory_url, args.timeout)
                candidate_parsed = _parse_advisory(candidate_advisory)
                if (
                    candidate_parsed["aix"]
                    or candidate_parsed["vios"]
                    or candidate_parsed["generic"]["AIX"]
                    or candidate_parsed["generic"]["VIOS"]
                    or candidate_parsed["apar_mappings"]
                    or (
                        candidate_parsed["fix_table"]
                        and (
                            candidate_parsed["affected"]["AIX"]
                            or candidate_parsed["affected"]["VIOS"]
                        )
                    )
                ):
                    advisory_text = candidate_advisory
                    parsed_advisory = candidate_parsed
                    advisory_file = downloads / advisory_name
                    advisory_file.write_text(advisory_text, encoding="utf-8")
            except Exception as error:
                print(
                    f"WARNING: advisory unavailable for {name}: {advisory_name}: {error}",
                    file=sys.stderr,
                )

        archive_extract = extracts / name
        error = extract_archive(
            archive, archive_extract, product_filter, parsed_advisory
        )
        advisory_source = advisory_name if advisory_text is not None else None
        if advisory_text is None:
            embedded_advisory = find_embedded_advisory(archive_extract)
            if embedded_advisory:
                advisory_text = embedded_advisory
                parsed_advisory = _parse_advisory(advisory_text)
                advisory_source = "Advisory.asc (inside tar)"
                (downloads / "Advisory.asc").write_text(
                    advisory_text,
                    encoding="utf-8",
                )
        if error is None or archive_extract.is_dir():
            classifications = classify_extracted_archive(
                archive, archive_extract, advisory_text, parsed_advisory,
                product_filter,
            )
        else:
            classifications = set(classify_text("", archive.name))
            if advisory_text:
                classifications.update(
                    _classifications_from_parsed_advisory(parsed_advisory)
                )
                classifications.update(classify_text(advisory_text, "advisory.asc"))
            if product_filter:
                classifications = {
                    classification
                    for classification in classifications
                    if classification_matches_filter(classification, product_filter)
                }
            classifications = sorted(classifications)
        file_index = _index_extracted_files(archive_extract)
        copy_download(archive, args.output, classifications)
        package_mappings = distribute_aggregate_packages(
            args.output,
            archive_extract,
            advisory_text,
            file_index,
            parsed_advisory,
            product_filter,
        )
        package_mappings += distribute_simple_fix_packages(
            Path("installp"),
            archive_extract,
            advisory_text,
            file_index,
            parsed_advisory,
            product_filter,
        )
        package_mappings += distribute_generic_fix_archives(
            Path("emgr"),
            archive_extract,
            advisory_text,
            file_index,
            parsed_advisory,
            product_filter,
        )
        package_mappings += distribute_installp_archives(
            Path("installp"),
            archive_extract,
            advisory_text,
            file_index,
            parsed_advisory,
            product_filter,
        )
        file_record = {
            "name": name,
            "url": source_url,
            "modified": entry["modified"].isoformat() if entry["modified"] else None,
            "classifications": classifications,
            "advisory": advisory_source,
            "aix_mappings": parsed_advisory["aix"],
            "advisory_levels": parsed_advisory["levels"],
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
            file_index,
        )
        write_manifest(package_manifest_dir, package_manifest_name, package_manifest)
        processed += 1
        print(f"{name}: {', '.join(sorted(classifications)) or 'UNCLASSIFIED'}")

    if args.package:
        archive_name = matching[0]["name"] if matching else None
        manifest_name = manifest_name_for_package(args.package, archive_name)
        existing_manifest = find_existing_manifest(manifest_name, args.output)
        if processed == 0 and existing_manifest is not None:
            if args.aggregate:
                aggregate_latest_directories(
                    (Path("installp"), Path("emgr")),
                    product_filter,
                )
            print(f"Processed 0 file(s). Manifest: {existing_manifest}")
            return 0
        manifest_dir = manifest_directory_for_package(
            package_mappings if processed else [],
            args.output,
            archive_extract if processed else Path("."),
            file_index if processed else None,
        )
    else:
        manifest_name = "manifest.json"
        manifest_dir = args.output
    manifest_path = write_manifest(manifest_dir, manifest_name, manifest)
    if args.aggregate:
        aggregate_latest_directories(
            (Path("installp"), Path("emgr")),
            product_filter,
        )
    print(f"Processed {processed} file(s). Manifest: {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
