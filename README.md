# AIX Security Fix Downloader

This Python 3 tool downloads recent security fixes from the IBM AIX security
efixes directory and sorts the downloaded archives by detected AIX release or
technology level.

The tool uses only the Python standard library and, for `.tar.Z` extraction,
an optional system `gzip` or `uncompress` command. It does not require `pip`.

## Requirements

- Python 3.9 or newer
- Network access to `https://aix.software.ibm.com`
- `gzip` or `uncompress` for `.tar.Z` archives

## Usage

Running the script without arguments prints complete help:

```sh
python3 aix_security_fetch.py
```

Download fixes modified in the last 30 days:

```sh
python3 aix_security_fetch.py --days 30 --output emgr
```

Preview matching files without downloading:

```sh
python3 aix_security_fetch.py --days 7 --dry-run
```

Download one named package independently of the days cutoff:

```sh
python3 aix_security_fetch.py --package aix_vios_advisory2
```

The package name may omit the `.tar` extension. The script locates the matching
archive and advisory in the IBM directory, downloads both, and creates
`AIX_<level>` and `VIOS_<level>` output directories as described in the
advisory.

Mandatory fixes listed in `mandatory_fixes.cfg` (one package per line, `#`
comments allowed) are always selected first, regardless of `--days`, and are
downloaded and distributed like regular fixes:

```sh
python3 aix_security_fetch.py --days 7
```

Download all directory entries, including advisories and signatures:

```sh
python3 aix_security_fetch.py --days 30 --include-all
```

Use another listing URL:

```sh
python3 aix_security_fetch.py --days 30 --url https://aix.software.ibm.com/aix/efixes/security/
```

Only unpack and distribute AIX packages (skip VIOS nested archives and
directories):

```sh
python3 aix_security_fetch.py --days 30 --filter AIX
```

Select both products explicitly:

```sh
python3 aix_security_fetch.py --days 30 --filter AIX,VIOS
```

Create the `*_Latest` aggregate directories after downloading:

```sh
python3 aix_security_fetch.py --days 30 --aggregate
```

This copies files from the highest version directory for each product line
(`AIX_7.2.*`, `AIX_7.3.*`, `VIOS_4.1.*`) into `AIX7.2_Latest`,
`AIX7.3_Latest` and `VIOS4_Latest` under both `installp/` and `emgr/`, then
adds shared fixes from `AIX_ALL`, `AIX_7.2`, `AIX_7.3` and `VIOS_ALL`.

## Command-Line Parameters

- `-d`, `--days DAYS`: positive number of days used as the modification-date
  cutoff; default: `30`
- `-p`, `--package PACKAGE`: download one named package without applying the
  `--days` cutoff
- `-o`, `--output DIRECTORY`: output root; default:
  `emgr`
- `-u`, `--url URL`: IBM AIX security fixes directory URL
- `--dry-run`: list matching entries without downloading or unpacking
- `--include-all`: include every listing entry instead of fix archives only
- `--filter PRODUCT`: only unpack and distribute packages for `AIX` or `VIOS`;
  repeat or comma-separate to select both
- `--aggregate` (aliases `--latest`, `--agregate`, `--lastest`): create
  `AIX7.2_Latest`, `AIX7.3_Latest` and `VIOS4_Latest` directories in `installp`
  and `emgr` from the highest version directories and aggregate directories
- `--timeout SECONDS`: HTTP timeout; default: `60`
- `-h`, `--help`: print command help

## Output Layout

- `downloads/`: original downloaded files in the program directory
- `extracted/`: unpacked contents for supported tar archives in the program directory
- `7200TL05SP13/`: example of a fully detected AIX release and service pack
- `AIX_7.2/` or `AIX_7.3/`: major-release fallback classification
- `UNCLASSIFIED/`: fixes for which no version could be detected
- `manifest.json`: source, cutoff, status and classification for every file

Daily runs create `manifest.json`. A named `--package` run creates one manifest
named after the fix advisory, for example:

- `--package aix_vios_advisory2` -> `emgr/manifest_aix_vios_advisory2.json`
- `--package perl_fix17` or `rpm_fix6` -> `installp/manifest_perl_advisory17.json` or `installp/manifest_rpm_advisory6.json`

A `--days` run also writes a per-package manifest for every downloaded fix
archive, using the same naming and directory rules as `--package`. If a
per-package manifest already exists, that archive is skipped and not downloaded
again.

For each fix tar, the script tries to download the matching advisory
`*_advisory*.asc`. Exact package-to-AIX-level rows from the `AIX Level / Fix`
table are saved as `AIX_<level>` directories and in `manifest.json`. If no
advisory mapping is available, the script reports `UNCLASSIFIED` rather than
guessing the technology level or service pack.

If the expected advisory is not present in the repository listing, the script
searches the extracted tar for `Advisory.asc` and uses that copy for exact
classification and package mappings.

Aggregate AIX/VIOS advisory tar files are also supported. For example,
`aix_vios_advisory2.tar` is matched with `aix_vios_advisory2.asc`, and exact
levels are recorded in `AIX_<level>` and `VIOS_<level>` directories.

The script also extracts every nested plain tar in an aggregate archive. It
copies each `.epkg.Z` package, together with matching `.sig` and `.4Ksig`
files, only to the AIX and VIOS level directories identified by that APAR in
the advisory. Proprietary `.epkg.Z` files are never unpacked.

`.rte` files are fileset install packages. The script copies each `.rte` file,
with matching `.sig` and `.4Ksig` signatures, into the program-root `installp/`
directory below `AIX_<level>` or `VIOS_<level>` directories. Proprietary
`.epkg.Z` packages continue to be placed under `emgr/`.

When an advisory has no exact level mapping but lists broad affected products
(for example `AIX 7.2, 7.3` and `VIOS 4.1`), the script classifies the fix as
`AIX_ALL` and/or `VIOS_ALL`. Nested `*installp*.tar` fix archives from the
advisory fix table are copied, together with their `.sig` and `.4Ksig`
signatures, into `installp/AIX_ALL/` and/or `installp/VIOS_ALL/`.

The parser recognizes explicit `7200TL05SP13`/`7200-05-13` forms and common
alphanumeric package prefixes such as `72...` and `73...`. It cannot infer the
exact technology level or service pack if IBM publishes no such information in
the archive name or contents.

## Security and Integrity

The script verifies TLS certificates by default. It does not automatically
verify PGP signatures or cryptographic checksums. Downloaded files should be
checked with the signatures and checksums published by IBM before installation.
Archive extraction refuses absolute paths, parent traversal, symbolic links,
hard links and device entries.

## Limitations

- Apache directory listing dates are expected in RFC 2822 format.
- Proprietary `.epkg.Z` packages are downloaded but are not unpacked.
- AIX 7.2 fixes may belong to different technology levels; the manifest will
  show `AIX_7.2` until an exact level can be decoded.
