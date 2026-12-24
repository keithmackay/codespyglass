# OSV-Scanner integration

CodeSpyglass integrates OSV-Scanner as an executable for the standard diligence profile. This keeps vulnerability matching and ecosystem parsing in the OSV tool while CodeSpyglass combines its findings with the project assessment. CodeSpyglass keeps its lightweight local dependency inventory as separate evidence. The minimized profile disables OSV and deps.dev lookups.

## Install and select the tool

Guided setup can explicitly prepare a pinned, hash-verified official OSV-Scanner release in CodeSpyglass’s cache. Advanced users can run `codespyglass tools prepare osv`, or install a supported v2 release separately following its official verification guidance. Without `--osv-scanner`, a scan uses `osv-scanner` on `PATH` if present, otherwise the prepared binary; an explicit `--osv-scanner PATH` always wins. It never installs or updates a tool during analysis. See [dependency coverage](DEPENDENCIES.md) for lookup states. This can point to a compatible build of `keithmackay/osv-scanner`; report normalization is based on the documented JSON output, so verify compatibility when changing versions.

The recommended default source is an official upstream release. The named fork is a valid override for testing or when it contains a needed change, but should be kept current with upstream. At review time, GitHub's compare pages showed the fork 69 upstream scanner commits behind and the SCALIBR fork 176 commits behind, with no fork-only commits reported:

- [OSV-Scanner fork comparison](https://github.com/google/osv-scanner/compare/main...keithmackay:main)
- [OSV-SCALIBR fork comparison](https://github.com/google/osv-scalibr/compare/main...keithmackay:main)

## Scan modes

The default scan performs online advisory and package-license lookup:

```shell
# Standard profile: online OSV.dev and deps.dev lookups.
codespyglass scan ./project
```

Online mode sends package names, versions, and ecosystems to OSV.dev, plus the public CVE or GHSA IDs of advisories that carry no severity (see [Advisories without a severity](#advisories-without-a-severity)). Package-license lookup uses OSV-Scanner's deps.dev integration and is enabled by default. `--minimal` disables both lookups and pseudonymous developer tracking. For offline advisory lookup, use `--vulnerability-scan offline --no-license-scan`; this reads an already downloaded local advisory database and makes no network requests. `--vulnerability-scan disabled` suppresses advisory matching, and `--no-license-scan` independently suppresses package-license metadata. Offline mode does not download or update database files and reports incomplete status if the local database is unavailable.

```shell
codespyglass scan ./project --no-license-scan
```

When package-license lookup is enabled, CodeSpyglass runs OSV-Scanner twice: first an advisory scan without `--licenses`, then a separate `--licenses --all-packages` run whose license records are used. Each run has its own time limit, so a slow deps.dev license lookup across many transitive packages cannot discard the advisory results. If the license run times out, cannot start or returns unusable output, CodeSpyglass queries the already-inventoried dependencies through the deps.dev HTTP fallback described below. The license lookup is then always reported partial, even when the fallback answers every query, because the fallback sees only inventoried dependencies and not the transitive packages `--all-packages` covers; the stderr warning names the reason.

`--lookup-timeout SECONDS` (default 600, at most 86400) bounds each OSV-Scanner run (advisory and license) and each deps.dev HTTP fallback request, so a scan with license lookup can spend up to about twice the limit in OSV-Scanner. If a run does not finish in time, the affected lookup (`vulnerability_lookup` or `package_license_lookup`) is reported partial with the limit named, and a `codespyglass: warning:` line is printed to stderr so the timeout also appears in a captured scan log.

With OSV-Scanner 2.x, CodeSpyglass always passes `--no-call-analysis=all`. Call analysis (Go reachability through govulncheck) loads and builds the scanned project's packages with the Go toolchain and can download modules, and CodeSpyglass never builds or runs scanned code. Advisories are matched by package version only, so a reported advisory may be unreachable from the project's code. OSV-Scanner 1.x ran call analysis only when explicitly requested, so its command is unchanged.

It uses OSV-Scanner's license feature, whose data comes from deps.dev. CodeSpyglass does not set an allowlist or make a legal-risk conclusion; it records returned SPDX identifiers and scanner-reported violations for review. Local detection of root-level LICENSE/LICENCE/COPYING/NOTICE files remains offline and only reports their presence. CodeSpyglass never enables guided remediation. Review [OSV-Scanner's data and privacy documentation](https://google.github.io/osv-scanner/usage/) when upgrading the scanner.

If OSV-Scanner's deps.dev gRPC lookup fails while advisory scanning succeeds, CodeSpyglass tries deps.dev's HTTP batch endpoint as a fallback when `curl` is available. It queries exact resolved package versions and exact declared versions (including PyPI `==VERSION` pins) only; unresolved version ranges and unpinned requirements (kind `unpinned`, no version) are never queried and remain visible as incomplete coverage. The fallback uses deps.dev's v3alpha `versionbatch` API, which permits up to 5,000 requests per batch and paginates large responses; the API is experimental and may change. Returned identities are compared in each registry's normal form: PyPI versions in the PEP 440 normal form with the release zero-padded to three components, as deps.dev reports them (`3.18` matches `3.18.0`, `0.66b2` matches `0.66.0b2`, but `3.18.1` never matches `3.18`); records keep the dependency's own version spelling. Reports identify the fallback source and mark coverage partial when any dependencies could not be queried. The status message names up to five queried versions that produced no record, each with its category: `not found in registry` (deps.dev answered without a version), `identity mismatch` (it returned a different package or version) or `no response`. `results.json` lists all of them under `package_license_missing`. This repeats package coordinates/version metadata to deps.dev, but still does not send source files. See the [deps.dev API reference](https://docs.deps.dev/api/v3alpha/).

## Normalized evidence

The local dependency inventory now includes reviewed pnpm lockfiles. Exact npm
coordinates from pnpm enter the same license lookup as npm lockfile and other
supported dependency records, with all contributing manifest paths retained.
`non_registry` entries are excluded explicitly, even if their selector resembles
a version. Workspace links, local paths, Git/tarball sources and custom registry
identities require separate license evidence. Registry responses with empty
license identifiers or missing version metadata remain partial rather than clean.
Advisory and license collectors have separate scope and completeness; a successful
OSV advisory scan does not establish complete package-license coverage.

CodeSpyglass stores scanner output in the existing `results.json` as normalized vulnerability records: advisory ID and aliases, package name, ecosystem, resolved version, OSV affected range types/events, fixed versions when the advisory provides them, a normalized severity level, advisory modified timestamp when supplied, relative source path, and source tool.

Severity is always one of `none`, `low`, `medium`, `high`, `critical`, or absent (shown as Unrated); a raw CVSS vector is never stored or shown as the severity. The level is resolved from the record itself, with no extra lookups, in this order: the highest base score computed from the record's `severity[]` entries (CVSS v3.x vectors, CVSS v4.0 vectors, or plain numeric scores) together with OSV-Scanner's `groups[].max_severity` for the group containing the advisory; then a textual `severity[]` rating such as the `Ubuntu` type (negligible counts as low); then `database_specific.severity` (GHSA ratings, with MODERATE mapped to medium); then the highest `affected[].ecosystem_specific.severity`. Scores map to levels as 0.0 none, 0.1-3.9 low, 4.0-6.9 medium, 7.0-8.9 high and 9.0-10.0 critical. Each record also carries `cvss_score` (the score the level came from), `cvss_vector` (the highest-scoring vector, kept verbatim as evidence) and `severity_source` (`cvss_v3`, `cvss_v4`, a numeric `<type>_score`, `osv_scanner_max_severity`, `severity_rating`, `database_specific` or `ecosystem_specific`). Report severity buckets list a `none` record with Low.

CVSS v3.x uses the standard v3.1 base-score formula. CVSS v4.0 is scored by a documented, conservative approximation rather than the official macro-vector lookup: the v4 base metrics are mapped onto v3.1 (Attack Requirements ignored, any user interaction treated as Required, each impact the worse of the vulnerable and subsequent system, any subsequent-system impact treated as a changed scope) and scored with the v3.1 formula. On the tested vectors this gives the same level as the official score or, at most, the next level up. Saved results from earlier versions that stored a vector in `severity` are bucketed by the same rules when re-rendered. Range events are preserved as evidence and are not interpreted by CodeSpyglass. When license lookup is enabled, normalized package/license records are also stored. Markdown links each advisory to OSV.dev. Absolute paths from scanner output are converted to paths relative to the scan root; paths outside the root are reduced to their basename.

### Advisories without a severity

Some databases publish advisories with no rating in any of these fields (many PyPA `PYSEC-` records, for example). CodeSpyglass then uses the alias records of the same vulnerability, and the highest rating found wins:

1. Other matches in the same scan that share an ID or alias. This needs no request, so it also works offline.
2. In online mode only, the OSV.dev record of each CVE or GHSA alias that no rated match already covers (`GET https://api.osv.dev/v1/vulns/<ID>`). Only the public advisory ID is sent. At most 200 IDs are looked up, no new lookup starts after 60 seconds, and lookups stop after three failures in a row. Withdrawn records are ignored.

A record rated this way names the alias record in `severity_advisory_id`; its `cvss_score`, `cvss_vector` and `severity_source` describe that record. An advisory that still has no rating is **unrated**: it is counted in its own bucket, never as medium, and the vulnerability priority treats it like a high match because it could be critical. The analyzer message states how many findings took an alias rating, how many remain unrated and how many lookups did not complete.

CodeSpyglass's `--exclude` patterns are applied to its local file-based analyzers, but are not translated to OSV-Scanner's version-dependent experimental exclusion flags. Results from lockfiles under folders declared with `--vendored` are kept and labelled `origin: "vendored"`; the analyzer message counts them, and the reports list them separately from first-party matches. OSV-Scanner applies its own ignore rules while recursively searching the scan root. Review that scope before running the standard scan, especially because its default mode is online.

Offline vulnerability data is managed by OSV-Scanner in its local cache. Its database age is not present in the JSON output consumed by CodeSpyglass, and upstream cache paths vary by OSV-Scanner version and platform. CodeSpyglass therefore marks otherwise successful offline results `partial` and states that freshness is unknown. CodeSpyglass does not impose a max-age policy or cache online scan responses. See the [OSV-Scanner offline database documentation](https://github.com/google/osv-scanner/blob/main/docs/offline-mode.md) for upstream cache behavior.

Scanner version, mode, result count, and partial/failed state appear in analyzer status. Exit code 1 is treated as a successful scan with findings; other nonzero result codes are partial and any parsed findings remain available. Missing executable and missing offline database are never reported as “no vulnerabilities.”

A completed match describes the package inventory returned by OSV; it does not establish complete transitive dependency resolution. In managed online acceptance, OSV-Scanner 2.7.1 returned valid direct-package advisory JSON while reporting a gRPC/ALPN transitive-resolution failure only on stderr. Its JSON contained no structured error/completeness field, so CodeSpyglass does not invent one from arbitrary diagnostic text. The HTTP license fallback recovers exact known coordinates; it cannot recover a missing dependency graph. Prefer reviewed resolved lockfiles where available and retain this coverage limitation when interpreting results.

When an in-scope `osv-scanner.toml` lists `IgnoredVulns`, the scanner is run a second time with `--config` pointing at an empty temporary file, so the ignored advisories can be shown as accepted or, when the entry has lapsed or gives no reason, as open. The first run keeps the repository's own configuration and remains the source of every other result. See [Recorded advisory exceptions](DEPENDENCIES.md#recorded-advisory-exceptions).

CodeSpyglass never runs `osv-scanner fix`, package managers, or project build scripts. It does not auto-install the scanner. Ordinary tests use recorded synthetic JSON and mocked subprocess results; they do not contact OSV.dev.

## Why SCALIBR is not embedded directly

OSV-SCALIBR is a Go library for software composition analysis, SBOM generation, and broader inventory including container analysis. Embedding it directly would require a Go bridge and create a second integration surface. OSV-Scanner already uses SCALIBR and exposes both vulnerability results and SBOM formats, so the executable adapter is the simpler fit for CodeSpyglass's current Python CLI. A direct SCALIBR bridge can be reconsidered if CodeSpyglass later needs inventory or container capabilities unavailable through OSV-Scanner's interface.

## Sources

- [OSV-Scanner JSON output](https://google.github.io/osv-scanner/output/)
- [OSV-Scanner offline mode](https://google.github.io/osv-scanner/usage/offline-mode/)
- [OSV-Scanner installation and release verification](https://google.github.io/osv-scanner/installation/)
- [OSV-SCALIBR README](https://github.com/google/osv-scalibr)
- [OSV API documentation](https://google.github.io/osv.dev/api/)
