# Agent Maintenance Instructions

This repository uses English for all source help text and documentation.

## Project Rules

1. The script must run without positional parameters and print its complete
   command-line help when no arguments are supplied.
2. Prefer Python standard-library modules. Do not add a dependency that requires
   `pip install` unless the repository maintainer explicitly changes this rule.
3. Keep `README.md` and all command help text in English.
4. Preserve safe HTTPS downloads and secure archive extraction. Never disable TLS
   certificate verification.
5. Do not extract symbolic links, hard links, device entries or paths outside the
   selected output directory.
6. Keep the exact IBM source URL configurable through `--url`.
7. Preserve the manifest, dry-run behavior and deterministic output layout.
8. Support `--package <name>` for selecting one package independently of
   `--days`. The package may omit `.tar`, `.tar.Z`, `.asc` or `.epkg.Z`.
9. Keep `downloads/` and `extracted/` at the program root. Do not place these
   directories under `--output`; only `manifest.json` and classified package
   directories belong in the output root.
10. Daily runs use `manifest.json`. Every `--package` run uses a package-specific
    manifest named `manifest_<advisory-group>.json`, for example
    `manifest_aix_vios_advisory2.json` or `manifest_perl_advisory17.json`.
    `.epkg.Z` and aggregate package manifests belong under `emgr/`;
    `.rte`/fileset manifests belong under `installp/`.

## AIX Version Classification

Decode IBM archive/package names carefully. Supported exact forms include
`7200TL05SP13`, `7200-05-13` and `7200_05_13`. Common major-release fallbacks
are `AIX_7.2`, `AIX_7.3`, `AIX_7.1`, `AIX_6.1` and `AIX_5.3`.

Do not guess an exact technology level or service pack from a package prefix
alone. If evidence is missing, copy the fix to `UNCLASSIFIED` and record the
evidence limitation in `manifest.json`.

For every fix tar, also download and inspect the corresponding
`*_advisory*.asc` file. Advisory files are authoritative evidence for package
to AIX-level mappings. For example, `perl_fix17.tar` pairs with
`perl_advisory17.asc`, and that advisory maps:

- AIX 7.2.5: `perl.rte.5.28.1.16`
- AIX 7.3.2: `perl.rte.5.34.1.16`
- AIX 7.3.3: `perl.rte.5.38.2.11`
- AIX 7.3.4: `perl.rte.5.38.2.11`

Classify fix packages into directories named `AIX_<major>.<minor>.<service-pack>`
when the advisory provides those exact AIX levels. Preserve the advisory name
and parsed mapping rows in `manifest.json`. Do not infer a different package
mapping when the advisory is unavailable or the table is ambiguous.

Aggregate advisories may contain multiple fix tar archives and proprietary
`*.epkg.Z` packages. For example, `aix_vios_advisory2.tar` pairs with
`aix_vios_advisory2.asc` and the advisory identifies exact AIX release levels
and VIOS fix-pack levels. Preserve both `AIX_<level>` and `VIOS_<level>` mappings
in `manifest.json`. Download and inspect `.epkg.Z` packages, but never claim that
they were unpacked.

If `*_advisory*.asc` is unavailable in the main listing, search extracted tar
contents for `Advisory.asc`. Use the embedded advisory as authoritative evidence
and preserve its source in `manifest.json`.

For aggregate advisories, unpack nested plain `.tar` archives and assign each
downloaded `.epkg.Z` package (plus its `.sig` and `.4Ksig` files) to the exact
AIX and VIOS directories selected by the APAR mapping in the advisory. Preserve
the package-to-APAR-to-level mappings in `manifest.json`.

Fileset packages with `.rte` names belong in the program-root `installp/`
directory, grouped as `AIX_<level>` or `VIOS_<level>`. Keep `.epkg.Z` packages
under `emgr/` and copy their `.sig`/`.4Ksig` companions to the
same exact AIX or VIOS directory.

## Archive Handling

- Plain `.tar` files should be extracted with `tarfile`.
- `.tar.Z` files may use `gzip -dc` or `uncompress -c`.
- `.epkg.Z` files are proprietary packages: download them, but do not claim that
  they were unpacked.
- Signature and advisory files are not fix archives unless `--include-all` is
  explicitly used.
- `--filter AIX` / `--filter VIOS` limits nested archive extraction,
  classification and package distribution to the selected product(s).
- `--aggregate` / `--latest` creates `AIX7.2_Latest`, `AIX7.3_Latest` and
  `VIOS4_Latest` directories in `installp/` and `emgr/` from the highest
  version directories plus shared fixes from aggregate directories.
- `mandatory_fixes.cfg` lists packages that are always downloaded first,
  regardless of `--days`, and distributed like regular fixes.

## Validation

Before completing changes, run at least:

```sh
python3 aix_security_fetch.py --help
python3 aix_security_fetch.py --days 7 --dry-run
python3 -m unittest discover -s tests -v
```

Network access may be unavailable on CI or developer machines. Dry-run and unit
tests should not depend on live network access.
