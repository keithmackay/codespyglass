# Public CodeSpyglass benchmarks — proposal for discussion

Status: proposed on 2026-12-04. No benchmark contributions are uploaded, no public
benchmark database has been created, and scans do not send benchmark telemetry.
Online advisory/license lookups retain their documented package-metadata network
behavior; see [privacy guidance](PRIVACY.md). The developer table, scan timing and local field-by-field preview are implemented; the collection service and public viewer described here are future work. The proposed first host is Cloudflare
D1/Workers with static public cohort releases. The [capacity assessment](CLOUDFLARE_BENCHMARK_CAPACITY.md)
checks current free allowances and a reproducible synthetic storage model.

The full candidate list of cross-project benchmarks, what each needs, whether it is captured today and what the pre-flight questionnaire or automated collection would have to add is in [Benchmark candidates](BENCHMARK_CANDIDATES.md).

## What would be useful

A shared dataset could help answer questions such as: how does test coverage
compare with similarly sized systems using the same languages? Which code
metrics are unusual for that type of project? How long should a scan take?

Start with aggregate project benchmarks. Keep detailed developer histories in
the local assessment. A generic name such as `dev 01` is a pseudonym, not a
guarantee of anonymity: language/year patterns can be linked to public Git
history. The ICO explains the distinction in its [pseudonymisation
guidance](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/data-sharing/anonymisation/pseudonymisation/)
and recommends evaluating realistic reidentification attempts in its
[anonymisation guidance](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/data-sharing/anonymisation/how-do-we-ensure-anonymisation-is-effective/).
Those sources inform this design; the proposed thresholds below are design
choices, not a certification that a dataset is anonymous.

## Proposed measurements

| Measurement | Local report | Proposed public presentation |
|---|---|---|
| Size and composition | Exact nonblank LOC, files and language/file-format breakdown; source/generated/vendor distinctions | Size bands and language shares rounded to 5 percentage points; small categories combined |
| Contributors | Generic author accounts and known history limits | Contributor-count bands and cohort distributions; Git accounts are not headcount |
| Contribution history | Added/removed text lines by contributor, language, UTC committer year and repository | Cohort distributions of project-level annual additions/removals; no contributor rows, labels or cross-project identifiers |
| Scan speed | Local collection, advisory/license lookup and optional static-tool elapsed seconds | Size/language/tool-profile cohorts, duration bands and approved quantiles; include coarse hardware/OS context |
| Quality | Five-point metric ratings with evidence and analysis coverage | Rating distributions and normalized measurements per supported metric, split by coverage, profile and definition version |
| Tests | Discovered tests and supplied coverage artifacts | Separately report artifact availability and measured coverage distribution; missing is unknown, never 0% |
| Dependencies/security | Installed/declaration versions, package findings and source evidence | Separately opted-in public-library/version observations and critical/high advisory matches in restricted intake; publish approved package/version/CVE cohort counts only |

Use KLOC to mean **1,000 nonblank lines** consistently. Do not compare that with
physical total lines from an external tool without a separate definition.
Historical added/removed lines are Git text diff counts; they can include
comments, blank lines and repeated rewrites. They are not equivalent to current
nonblank LOC, hours worked, productivity or code ownership.

Coverage artifacts can overlap and describe different test runs. Do not sum
their numerators/denominators blindly. Initially publish coverage only for a
single explicitly selected, scoped artifact with its tool/type and provenance;
otherwise publish availability alone. Do not execute project tests to create it.

Every measurement needs a unit, definition version, applicable/assessed counts,
scope, and `measured`, `partial`, `not_applicable` or `unknown` state. Language
pack version/capabilities, CodeSpyglass version, scan profile, generated/vendor
policy, SQL dialect and Git history bounds belong in comparability metadata.
No universal quality score should conceal unsupported metrics.

## Runtime now available locally

New scans include a `scan_timing` object in `results.json` and the full JSON
embedded in the HTML report:

- `collection_seconds`: elapsed collection and assessment time measured with a
  monotonic clock.
- `local_analysis_seconds`: that time excluding advisory/license lookup and
  optional static-tool execution. It includes built-in inventory/analyzers,
  local Git activity, ratings and the code map.
- `advisory_license_seconds`: the OSV/license lookup block, including its own
  cache/network work; zero when disabled.
- `optional_static_tools_seconds`: the selected native static-tool block,
  including snapshot preparation; zero when disabled.

Setup prompts, tool installation, pre-scan scope selection, HTML/JSON rendering
and file writing are excluded. These are sequential elapsed-time components,
not summed CPU time. `project_discovery` states whether project discovery was
reused from before the timer or performed within it. OS, architecture and
logical CPU count are recorded without
host/user names or absolute paths. CPU model, memory, disk, contention and cache
state remain unknown, so this is observed scan duration, not a controlled speed
benchmark. Older reports have no base-runtime measurement; do not derive it
from their start/end timestamps. The earlier Ainstein scan's total duration
cannot be relabeled as base scan time.

## Explicit opt-in: what leaves the computer

The implemented `codespyglass benchmarks preview` command builds an allowlisted payload locally, displays every outgoing field in plain language in a sibling HTML page, and allows its download. See the [exact local field contract](BENCHMARK_PREVIEW.md). A future guided **Preview benchmark contribution** action can use the same helper. A separate **Share these statistics** action would submit that exact
preview to the chosen service. It must not submit `results.json` or HTML. No
checkbox should be preselected; declining leaves local scans/reports usable. Selecting
library sharing must be a separate choice because combinations of public
packages and versions can identify a private project.

The preview should show the following consent manifest, with the actual values,
unknowns and excluded-field counts, before anything is sent. The broader service fields below include future coverage/history metadata; the [implemented preview contract](BENCHMARK_PREVIEW.md) is the authoritative exact list today. The initial local
preview groups inventory, reference and selected-advisory fields under one
explicit library-inventory choice; every included subgroup is still listed:

| Consent group | Fields sent to restricted intake | Public output after release review |
|---|---|---|
| Core: measurement definitions | Schema/consent-policy versions; CodeSpyglass version; selected metric/profile/pack-definition versions; coarse observation year | Definitions and eligible sample counts |
| Core: project context | Fresh random submission ID; project size/contributor-count bands; generated/vendor policy; language names and coarsened shares | Cohort counts and distributions; never individual project rows or submission IDs |
| Core: quality/test evidence | Allowlisted metric IDs, unit/definition, grade or coarsened measured value, applicability and coverage status; test-artifact availability and selected aggregate coverage band | Metric/coverage distributions with unknown and incomplete counts |
| Core: history/runtime context | Coarse history span and partial/shallow/limited states; project-level additions/removals bands; runtime components in bands, profile, OS/architecture and coarse CPU-count band | Broad annual change/runtime distributions in compatible cohorts |
| Optional: public-library inventory | Public registry ecosystem and package name; observed exact version or unknown; declaration-kind; direct/transitive/unknown relationship; runtime/development/unknown scope; resolution status | Eligible package/version adoption counts or bands, without project linkage |
| Optional: version reference | Registry/source identifier; latest stable reference version; reference observation date; known/unavailable/unsupported status; validated comparison status | Approved update-lag/adoption trends with reference date and comparison limits |
| Optional: advisory correlation, requiring library consent | Critical/high CVE IDs and supplied advisory aliases; source and source severity/date; version-match state; advisory lookup date/status | Eligible affected-version/project cohort counts with matching-coverage denominators; no project list |

Every optional group must be named separately in the preview and included in the
recorded consent selection. A future form should say, for example: “Share public
library names, recorded dependency versions, current-version references and selected
critical/high advisory IDs with the benchmark operator; publish only reviewed
aggregate trends.” If reference metadata was not retrieved, show **unknown**;
do not silently enable new registry lookups to complete a publication preview.

Exclude project/application/repository names, paths, remote URLs, source text,
commit IDs, exact project/commit timestamps, author identities, decoder sheets, developer IDs,
private mappings, raw findings and credential information. Package observations
are included only under the separate library consent above. Exclude private
registry packages and private scopes, URL/git/workspace/file dependencies,
registry credentials and unverified internal package names. A syntactically
valid package name is not proof that it is public. The initial offline preview
requires an explicit operator-supplied catalog assertion for every included
public package and observed exact version; it performs no registry verification
itself. Entries absent from that catalog stay excluded. Catalog assertions can
be mistaken and must not be described as independent public-registry proof;
future server-side ingestion must independently validate public coordinates
before accepting them. Public package-reference retrieval dates may be retained
separately from the excluded project/commit timestamps. Do not
send hashes of these identifiers as a substitute: those can still be linked.
Use a new random submission identifier, with no persistent machine identifier.

Exact private measurements can also fingerprint a company. Prefer coarsened
project summaries in the restricted intake table and publish only cohort
aggregates. Developer-level benchmarking would require a separate product and
privacy decision; it is excluded from the proposed first release. Organization
permission to share assessed data and any applicable participant permissions
need to be settled before collection launches.

## Library versions and an annual state-of-play analysis

Keep the **observed project version** separate from the **registry current
stable reference**. Lockfile exact resolutions, manifest ranges and unresolved
references are different evidence. Preserve that distinction, and do not infer
runtime deployment from a dependency's presence. Runtime/development and
direct/transitive remain unknown unless the inventory supports them.

Record current-version references with ecosystem, package, registry/source,
retrieval date, reference version and status. “Current” means current at that
reference date, not a timeless property. Exclude prereleases by the recorded
ecosystem policy; retain deprecated/withdrawn/unknown flags where supplied.
Version ordering is ecosystem-specific: unsupported schemes must not produce
invented “versions behind” or upgrade recommendations. A new major release is
not automatically a compatible or appropriate update.

Deduplicate public package/version and CVE-reference catalogs across projects.
Keep immutable annual/period project observations, independent dated
current-version baselines, and dated advisory versions. Re-running today's
advisory database against a historical inventory answers a different question
from “what was known then”; annual releases must label which question they
answer. If historical metadata is unavailable, say so.

Count a package/version once per distinct eligible project/period, even if
several manifests reference it. Preserve multiple installed versions without
counting that project as multiple projects. Deduplicate CVE aliases when
computing impact counts; a GHSA without a CVE retains its advisory ID. A
critical/high version match is potential exposure, not proof of reachable code,
deployment, successful exploitation or a confirmed incident.

Useful annual outputs include package adoption/version shares, supported
update-lag distributions, projects with at least one critical/high version
match, and concentration of matches in commonly used packages. Show the
inventory/advisory lookup coverage, unknowns, reference date and distinct-project
denominator next to each result. Compare compatible samples and show annual
sample changes: opted-in reviewed projects are a selected sample, not a random
representation of the whole software industry. Small/rare package/version/CVE
cells need the same disclosure review as other cohorts.

## Storage and website

Start with Cloudflare D1 behind a bounded Worker submission API and a static
read-only benchmark website. [The free-tier assessment](CLOUDFLARE_BENCHMARK_CAPACITY.md)
projects room for a bounded pilot and explains storage, daily-ingestion and
retention limits. Choose account ownership, location requirements and retention
before deployment. There is no need to expose intake tables to public browsers.

| Restricted table | Purpose |
|---|---|
| `benchmark_submissions` | Random ID, schema/profile/definition versions, coarse project context, consent revision, withdrawal-token digest, moderation state and coarse submission period |
| `benchmark_measurements` | Submission ID, allowlisted metric/language, unit, bounded/coarsened value, applicability/coverage and history-window descriptors |
| `benchmark_dependencies` | Consented observation ID, public package/version reference, relationship/scope/knownness and dated reference IDs; no source paths |
| `public_package_versions` / `package_reference_baselines` | Deduplicated public ecosystem/name/version catalog and separate dated stable-version references |
| `advisory_references` / `package_advisory_matches` | Dated public CVE/advisory metadata and version-match references; source severity and lookup status retained |
| `benchmark_releases` | Fixed release period, eligibility policy, metric definitions and approved cohort dimensions |
| `benchmark_cohorts` | Released cohort key, distinct-project count, quantiles/ranges and missingness; the only dataset the public API reads |

Ingestion must reject unknown fields and oversized payloads, validate allowed
languages/metrics and numeric bounds, rate-limit, and put records in a pending
state. Moderation and duplicate-submission controls are necessary to avoid
poisoning. Count independent projects, not repeat scans, and document that
independence cannot be proved from anonymous client claims alone. Private
project tokens could support replacement/withdrawal without public linkage;
they must never be exposed in the benchmark data.

Separate ingestion, administrative review and public release paths. D1 bindings
must stay server-side; D1 is not PostgreSQL and PostgreSQL row-security guidance
does not apply to it. Public browsers should receive approved static releases,
without a database binding or intake-reading endpoint. Deployment tests must
prove that public and anonymous API paths cannot read submissions or package
observations. Authorization, migrations and moderation need their own tests.

The website should filter by size, primary language mix, scan profile and
coverage; show sample counts, unknowns and definitions next to each chart;
and provide CSV/JSON downloads of **released cohort aggregates**. A project may
compare its local measurements with downloaded public cohorts without uploading
anything. Do not offer a public project or developer leaderboard.

## Release rules to agree

Proposed starting policy: require at least **10 independent eligible projects**
per published cohort, use broad size/contributor bands, and combine rare
languages. Ten is a starting review threshold, not a privacy guarantee. Avoid
arbitrary filters, exact dates, minima/maxima and drilldowns that isolate one
project. Suppress complementary cells where totals would reveal a small group.
Use fixed periodic releases, because overlapping cohorts and before/after
queries can otherwise reveal individual submissions. Quantiles also need a
disclosure review; for small cohorts, publish broad distributions only.

A private withdrawal token should remove a contribution from future releases;
previous public downloads cannot be recalled. Define retention and withdrawal
behavior visibly before accepting a submission. Reassess reidentification and
linkage risk against realistic public Git/project information before launch.

## Suggested delivery sequence

1. Agree the public fields, privacy/reuse policy, consent authority, minimum
   cohort sizes, hosting region and operator. Decide whether the goal is open
   research data, customer comparison, or both.
2. The local preview/export contract and boundary/privacy fixtures are delivered. Independently review identifiability and measurement comparability before collecting real submissions; implement the future coverage/history/advisory provenance fields before claiming those comparisons.
3. Build restricted ingestion, moderation, deduplication/withdrawal and versioned
   database migrations; prove access separation and suppressed-cell behavior.
4. Seed only synthetic examples first, then explicitly consented pilot projects.
   Release the read-only cohort viewer and downloadable aggregates after the
   minimum sample and disclosure tests pass.

Decisions for discussion: aggregate-only first release (recommended), region
and operator, allowed reuse/license, whether exact private intake is ever
necessary, repeated-scan replacement, and whether independently verified
submissions should be a separate cohort. No public database launch or real-data
publication is included in the current implementation.
