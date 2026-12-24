> **Moved.** Benchmarking (the ingestion, ranking and placement service and its design) moved to a separate, private project, `codespyglass-server`, on 2026-12-24. The canonical, maintained copy of this document is there. This copy is **frozen** and kept only so existing links keep working. Client-side work (the pre-flight questionnaire, the payload exporter and local preview, and the local percentile comparison) stays in this repository.

# Benchmark candidates: what could be compared across projects

Status: draft for team review, 2026-12-22. Nothing here is implemented as a benchmark: no data is uploaded, no benchmark database exists and no submission payload is generated. This document lists every cross-project benchmark we could meaningfully consider, what each needs, whether CodeSpyglass already captures it and what we would have to add to the pre-flight questionnaire ([#164](https://github.com/keithmackay/codespyglass/issues/164)) or to automated collection to produce it.

It feeds three decisions, in this order:

1. **Which metrics we track** (mark the "Track?" column in the tables below).
2. **The submission payload and the amended #164 questionnaire** (opt-in, blinded, banded; see [#163](https://github.com/keithmackay/codespyglass/issues/163) and the existing [`PUBLIC_BENCHMARKS_PROPOSAL.md`](PUBLIC_BENCHMARKS_PROPOSAL.md) and [`BENCHMARK_PREVIEW.md`](BENCHMARK_PREVIEW.md)).
3. **The database that stores them** (secure, write-only ingestion; see [`CLOUDFLARE_BENCHMARK_CAPACITY.md`](CLOUDFLARE_BENCHMARK_CAPACITY.md)).

## How to read this document

**Captured today** is based on a self-scan and the code as of this date.

| Label | Meaning |
|---|---|
| **Yes** | Already in `results.json` (path or feature named). It still needs adding to the benchmark payload unless it is in today's preview payload (marked "in preview"). |
| **Partial** | Some of the inputs exist; the gap is stated. |
| **No** | Not collected. The "To produce it" column says how. |
| **Q** | Needs an answer from the user in the pre-flight questionnaire. |
| **Hosted** | Needs an opt-in hosted integration (`--hosted github` or `azure-devops`, Zendesk adapter, website assessment). |

**Tier** is a suggestion for discussion: **1** = strong signal and already captured or cheap; **2** = useful, needs modest additions; **3** = valuable but needs new collection, an online lookup, a hosted source or careful privacy handling.

**Shape** shows how the value would travel in a blinded payload: *band* (bucketed number), *share* (rounded percentage), *level* (1 to 5 rating), *count band*, *flag* (yes/no/unknown), *percentiles* (computed server-side from banded inputs).

### Ground rules every metric below inherits

- **Per language.** Code metrics are compared within a language (and infrastructure pack), never across a mixed bag. A project contributes one row per language it actually uses, weighted by that language's share, and a metric that does not apply to a language is *not applicable*, not zero.
- **Unknown is not zero.** Every value carries a state (`measured`, `partial`, `not_applicable`, `unknown`). A missing or unavailable value never enters a distribution as 0.
- **Definition versions.** Every metric carries a definition version and the CodeSpyglass and language-pack versions; distributions are never mixed across incompatible versions.
- **Scope matters.** Results depend on the folder selection ([#161](https://github.com/keithmackay/codespyglass/issues/161): tests, build output and vendored code are unchecked by default), the history window and the scan profile (`--minimal` omits online lookups and developer tracking). These go in the comparability metadata.
- **Normalise.** Counts are compared per KLOC (1,000 nonblank lines), per developer, per 100 dependencies or per week as stated, not raw.
- **Minimum cohort size.** A percentile is released only when enough comparable projects exist (a number to be set in the infrastructure document, for example 20 to 30); otherwise the answer is "not enough comparable projects yet".
- **No individuals.** Developer-level figures (rework, AI share, commits per person) are only ever submitted as project-level aggregates. They describe working patterns, not individual performance, and must not be presented as a league table.

---

## 1. Cohort dimensions: who is compared with whom

Benchmarks are only meaningful against comparable projects. These attributes define the cohorts. The first block is what the preview payload already carries.

| ID | Dimension | Why it matters | Captured today | To produce it | Tier | Shape | Track? |
|---|---|---|---|---|---|---|---|
| CD-1 | Primary language(s) and mix | Every code metric is per language | **Yes** (language shares, in preview) | none | 1 | share (5-point rounding) | [ ] |
| CD-2 | Size (KLOC) | Size changes every distribution | **Yes** (in preview) | none | 1 | band | [ ] |
| CD-3 | File count | Distinguishes many small files from few large ones | **Yes** (in preview) | none | 1 | band | [ ] |
| CD-4 | Project age | Maturity curves: rework, KTLO share, debt | **Partial** (`first_commit_at` in `insights.delivery` and developer activity; wrong for imported or squashed history) | Q: optional "product age" (#164) overrides the inferred date; record which was used | 1 | band | [ ] |
| CD-5 | Development team size, by role | Normalises everything per developer; role mix (QA, data science, UI/UX) changes test and quality patterns | **Partial** (distinct Git author accounts, not headcount; Git accounts are not people) | Q: headcount for managers, developers, QA, data science, UI/UX (#164) | 1 | count bands per role | [ ] |
| CD-6 | ARR, product and company | Business scale: compare like-sized businesses; enables revenue-normalised metrics (section 12) | **No** | Q: ARR for the product and the company, with currency and fiscal basis (#164). Blinded payload includes it as a band by default (product-owner decision on #163/#164) | 1 | band | [ ] |
| CD-7 | Product type | A mobile app, an SDK and an internal tool have different norms | **No** | Q: one choice (web SaaS, mobile app, desktop, embedded/firmware, data/ML platform, library/SDK, internal tool, game, other) | 1 | category | [ ] |
| CD-8 | Customer type | B2B, B2C, internal and public-sector projects differ in release and support practice | **No** | Q: one choice (B2B, B2C, internal, public sector, mixed) | 2 | category | [ ] |
| CD-9 | Industry / domain | Regulated domains (finance, health) test and secure differently | **No** | Q: coarse industry list, optional | 2 | category | [ ] |
| CD-10 | Regulatory and compliance regime | Explains security and documentation differences | **No** | Q: multi-select (SOC 2, ISO 27001, HIPAA, PCI-DSS, GDPR-scoped, none, other) | 2 | flags | [ ] |
| CD-11 | Deployment model and release practice | Continuous deployment, packaged releases and app-store releases are not comparable on deploy frequency | **Partial** (tag cadence from Git; deployment records with `--hosted`) | Q: how the product reaches users (continuous deploy, scheduled releases, app store, packaged/on-prem, library) and how often, as a self-description to cross-check the measured cadence | 1 | category | [ ] |
| CD-12 | Repository architecture | Monorepo vs polyrepo vs many services changes module and coupling metrics | **Partial** (`project_structure.projects`, nested repository count, module graph) | Q: optional "number of repositories/services in the product" | 2 | band | [ ] |
| CD-13 | Code host and tracker | GitHub, Azure DevOps, GitLab and others expose different evidence | **Partial** (remote URL host and hosted provider used) | none (record provider as metadata) | 2 | category | [ ] |
| CD-14 | Development methodology | Scrum, Kanban or ad hoc explains cadence and branch patterns | **No** | Q: optional single choice | 3 | category | [ ] |
| CD-15 | Greenfield vs legacy | A re-platforming project has very different rework and KTLO | **No** | Q: choice (new build, mature, legacy/maintenance-mode, re-platforming) | 2 | category | [ ] |
| CD-16 | Contractor / outsourced share | Affects knowledge concentration and turnover | **No** | Q: band (none, under 25%, 25 to 50%, over 50%) | 3 | band | [ ] |
| CD-17 | Open source vs closed | Public repos differ in review, docs and contributor patterns | **Partial** (license files; repo visibility only via `--hosted`) | Q: one choice | 2 | flag | [ ] |
| CD-18 | Company size and stage | Headcount band and funding stage of the company | **No** | Q: optional bands (company employees; stage) | 3 | band | [ ] |
| CD-19 | Region | Coarse region only, for time-zone and labour-market context | **No** | Q: optional continent-level choice | 3 | category | [ ] |
| CD-20 | Scan profile and history bounds | Comparability metadata, not a cohort | **Yes** (in preview: profile, history status) | none | 1 | metadata | [ ] |

---

## 2. Size and composition

| ID | Metric | Inputs | Captured today | To produce it | Tier | Shape | Track? |
|---|---|---|---|---|---|---|---|
| SZ-1 | Size in KLOC | Nonblank physical lines of inventoried text files | **Yes** (`project_structure.loc`, in preview as band) | none | 1 | band | [ ] |
| SZ-2 | Composition by purpose: source, tests, docs, config/data, dependency metadata, generated, third-party, assets | File classification | **Yes** (`project_structure.categories`). Note: with #161, tests/build/vendored folders are unchecked by default, so test and vendored line counts come from the `folder_selection` per-folder counts, not the code-metric inventory | none for the data; define which of the two counts the benchmark uses | 1 | share | [ ] |
| SZ-3 | Language mix and number of languages | Per-file language | **Yes** (in preview) | none | 1 | share | [ ] |
| SZ-4 | Generated and vendored share | Source-origin classification | **Yes** (`source_origin`, `folder_selection`) | none | 2 | share | [ ] |
| SZ-5 | Repository / project / module counts | Nested-repo scan, module graph | **Yes** (`project_structure.projects`, `insights.module_graph.modules`) | none | 2 | count band | [ ] |
| SZ-6 | File size distribution (median, p90, largest-file share of LOC) | Per-file LOC | **Partial** (per-file LOC is in `files`; not summarised) | Summarise in the benchmark exporter | 2 | band | [ ] |
| SZ-7 | Churn-adjusted size (lines added and removed over the window) | Git numstat | **Yes** (`developer_activity.totals`, in preview as bands) | none | 2 | band | [ ] |

## 3. Code quality and maintainability (per language)

| ID | Metric | Inputs | Captured today | To produce it | Tier | Shape | Track? |
|---|---|---|---|---|---|---|---|
| QL-1 | Function length: median, p90, share over the threshold | Parser-backed function spans | **Yes** (`maintainability.function_length`; per function in `language_analysis.files`). Preview carries only the 1 to 5 level | Add the distribution summary to the exporter | 1 | percentiles, share | [ ] |
| QL-2 | Nesting depth: median, p90, share over the threshold | Parser | **Yes** (`maintainability.nesting`) | Same | 1 | percentiles, share | [ ] |
| QL-3 | Branching (decision points) per function, a cyclomatic proxy | Parser | **Yes** (`maintainability.branching`, `syntax-decisions-v1`). It counts decisions; it is not full cyclomatic or cognitive complexity | Add cognitive complexity natively or via SonarQube (QL-8) | 1 | percentiles, share | [ ] |
| QL-4 | Share of functions or files above complexity thresholds | Derived from QL-1 to QL-3 | **Yes** (derived) | Exporter | 1 | share | [ ] |
| QL-5 | Analysis coverage: share of source files parsed and analysable | Parser status | **Yes** (`analysis.source_coverage`) | none; needed to qualify every other metric | 1 | share | [ ] |
| QL-6 | Comment and docstring density per language | Comment spans | **No** (not confirmed as reported today; the parsers see comments but no metric exposes them) | Language packs report comment lines versus code lines | 2 | share | [ ] |
| QL-7 | Code duplication share | Token or line clone detection | **No** natively | Native clone detector (large) or take SonarQube's value when `--extra-tool sonarqube` is used (QL-8) | 3 | share | [ ] |
| QL-8 | SonarQube ratings, debt ratio, duplications, cognitive complexity | SonarQube run (#167) | **Partial** (section exists but only when the opt-in tool is run; needs Java 21; no live run recorded yet) | Include the SonarQube block's headline values, labelled by SonarQube version and rule set | 3 | level, share | [ ] |
| QL-9 | TODO / FIXME / HACK marker density | Comment text | **No** | Comment scan in the language packs (marker counts only, never text) | 3 | count per KLOC | [ ] |
| QL-10 | Static-analysis findings per KLOC from optional tools (ruff, bandit, hadolint, gitleaks and others) | Tool output | **Partial** (`external_tool_runs`, attributed separately) | Normalise per KLOC per language; only for projects that ran the tools | 3 | count band | [ ] |
| QL-11 | Type-annotation / strictness adoption (for example Python hints, TypeScript strict) | Parser, config files | **No** | New per-language rule | 3 | share, flag | [ ] |
| QL-12 | Dead or unused code | Cross-file reachability | **No** | Large; probably out of scope | 3 | share | [ ] |

## 4. Testing

| ID | Metric | Inputs | Captured today | To produce it | Tier | Shape | Track? |
|---|---|---|---|---|---|---|---|
| TS-1 | Test-to-source LOC ratio | Test and source line counts | **Yes** (composition and `folder_selection` counts; see the note in SZ-2) | none | 1 | share | [ ] |
| TS-2 | Test discipline: share of source-changing commits that also touch tests | Git history | **Yes** (`insights.delivery.aggregate.test_discipline`) | none | 1 | share | [ ] |
| TS-3 | Test coverage percentage | A coverage artifact (lcov, Cobertura, JaCoCo) | **Partial** (artifact presence only; percentage is null in the preview because artifacts are not combined) | Parse one explicitly selected artifact with tool and provenance; add a Q: "Overall coverage your CI reports (optional, self-reported)" as a fallback, flagged as self-reported | 1 | band | [ ] |
| TS-4 | Test case count and density per KLOC | Parser or test-runner conventions | **No** (test files and LOC are known; case counts are not) | Per-language test-case detection (for example `test_` functions, `@Test`, `it(`) | 2 | count per KLOC | [ ] |
| TS-5 | Published test results: volume and green-with-failing-tests share | CI test publication | **Hosted** (GitHub and Azure DevOps `tests` signal group) | none for hosted users | 2 | share | [ ] |
| TS-6 | CI duration and queue time | Pipeline run data | **Hosted** (`pipelines` group: queue and run times) | none | 2 | percentiles | [ ] |
| TS-7 | Flaky test rate | CI history with retries | **No** | Needs rerun-aware CI data; hosted only; large | 3 | share | [ ] |
| TS-8 | Test-type mix (unit, integration, end to end) | Path and framework heuristics | **No** | Heuristic by folder and framework names (low confidence) | 3 | share | [ ] |
| TS-9 | QA staffing ratio (QA to developers) | Team size by role | **Q** (#164 team size by role) | none beyond #164 | 1 | ratio band | [ ] |

## 5. Security

| ID | Metric | Inputs | Captured today | To produce it | Tier | Shape | Track? |
|---|---|---|---|---|---|---|---|
| SC-1 | Known dependency advisories by severity, per 100 dependencies and per KLOC | OSV lookup | **Yes** (`vulnerabilities`, severity normalised; needs the default online lookup, off under `--minimal`) | none | 1 | count band by severity | [ ] |
| SC-2 | Direct versus transitive and dev-only share of advisories | Dependency graph | **Yes** (direct/transitive path and dev-only flag per advisory) | none | 2 | share | [ ] |
| SC-3 | Advisory exposure window: time from advisory publication to fix or to the scan | Advisory published date, fixed version, dependency version | **Partial** (fixed versions and modified date are kept; the published date is not) | Add the OSV published date to the advisory record | 2 | percentiles | [ ] |
| SC-4 | Share of advisories in packages the code imports | Import-to-package mapping | **Partial** (`dependency_usage`: "used by" files; imports, not call reachability) | none; label as import-based | 2 | share | [ ] |
| SC-5 | Source security rule hits per KLOC by language | Language security packs | **Yes** (`security.source_patterns`, per language) | none | 1 | count band | [ ] |
| SC-6 | Exposed secrets: confirmed-pattern count, heuristic count, history-only count | Secret scan (#33) | **Yes** (`secrets_crypto_review.secrets`, `security.exposed_secrets`) | none; submit counts only, never values or fingerprints | 1 | count band | [ ] |
| SC-7 | Committed key and credential files | File-name rules | **Yes** (`security.secret_files`) | none | 2 | flag, count band | [ ] |
| SC-8 | Cryptography hygiene: weak or deprecated algorithm findings; presence of quantum-vulnerable public-key use; algorithm mix | Crypto review (#33) | **Yes** (`security.cryptography`, `secrets_crypto_review.cryptography`) | none | 1 | count band, flag | [ ] |
| SC-9 | Hosted security features on: Dependabot or equivalent, secret scanning, code scanning, push protection | Provider settings | **Hosted** (`advanced-security` and `governance` groups) | none for hosted users | 2 | flags | [ ] |
| SC-10 | Open alerts by severity and by age | Provider alert APIs | **Hosted** | none | 3 | count band | [ ] |
| SC-11 | Merge gating: required reviews, required checks, share of default branches protected | Branch policies and rulesets | **Hosted** (`branch-policies`, merge gates) | none | 1 | share | [ ] |
| SC-12 | Infrastructure-as-code misconfiguration hits per KLOC | Terraform, Kubernetes, Helm, Dockerfile, CloudFormation, Bicep, CI packs | **Partial** (rules exist per pack; not normalised) | Normalise per KLOC per pack | 2 | count band | [ ] |
| SC-13 | Supply-chain hygiene: pinned CI actions, signed commits or tags, SBOM present, lockfile committed | File and history checks | **Partial** (lockfiles are parsed; the rest are **No**) | New rules (low effort for pinning and SBOM presence; signing needs Git signature flags) | 2 | flags | [ ] |
| SC-14 | License risk: share of dependencies with copyleft, unknown or missing licenses | deps.dev license lookup | **Yes** (`package_licenses`, `package_license_missing`; needs the online lookup) | none | 2 | share | [ ] |

## 6. Dependencies

| ID | Metric | Inputs | Captured today | To produce it | Tier | Shape | Track? |
|---|---|---|---|---|---|---|---|
| DP-1 | Dependency count per KLOC; direct versus transitive | Manifests and lockfiles | **Yes** (`dependencies`) | none | 1 | count band | [ ] |
| DP-2 | Ecosystem mix (npm, PyPI, Maven, NuGet, Cargo, Go and others) | Manifests | **Yes** | none | 2 | share | [ ] |
| DP-3 | Dependency freshness: major versions behind, age of the pinned version | Latest-version and release-date lookup per package | **No** (the public-library catalog uses an operator-supplied reference version, with no registry verification) | New opt-in registry or deps.dev lookup (sends package names; same posture as the OSV and license lookups) | 3 | percentiles | [ ] |
| DP-4 | Lockfile presence and pinning share | Manifest and lockfile pairs | **Partial** (lockfiles are read; no summary metric) | Add a summary | 2 | share, flag | [ ] |
| DP-5 | Abandoned or deprecated packages | Registry deprecation data | **No** | Opt-in lookup (as DP-3) | 3 | count band | [ ] |
| DP-6 | Duplicate versions of the same package | Dependency list | **Partial** (derivable from `dependencies`) | Exporter | 3 | count band | [ ] |

## 7. Delivery performance (DORA and flow)

These are measured from Git where possible and from the hosted evidence otherwise. None is a substitute for production incident data, which we do not have (see the questionnaire additions in section 16.1).

| ID | Metric | Inputs | Captured today | To produce it | Tier | Shape | Track? |
|---|---|---|---|---|---|---|---|
| DL-1 | Release cadence: tags per period, median days between tags | Git tags | **Yes** (`delivery.aggregate.releases`) | none | 1 | percentiles | [ ] |
| DL-2 | Deployment frequency | Deployment records | **Hosted** (`deploys` group: records per day, environment count) | Q: self-described release practice (CD-11) to interpret | 1 | band | [ ] |
| DL-3 | Lead time for changes: PR opened to merged; first commit to merge | PR timestamps | **Partial** (PR cycle time with `--hosted`; first commit to production is not measurable from Git) | State the definition as "PR cycle time", never "DORA lead time" | 1 | percentiles | [ ] |
| DL-4 | Change failure rate | Incident or rollback linkage | **Partial** (proxies only: revert share, fix share, default-branch CI failed share) | Q: optional "incidents caused by releases in the last 90 days" to calibrate; label the proxy clearly | 2 | share | [ ] |
| DL-5 | Time to restore | Incident data | **Partial** (default-branch CI recovery time with `--hosted`; not production) | Q: optional self-reported median time to restore | 2 | percentiles | [ ] |
| DL-6 | Pull-request size: median lines, share of large PRs | PR data | **Hosted** (GitHub; Azure DevOps does not report lines per PR) | none | 1 | percentiles, share | [ ] |
| DL-7 | Review practice: time to first review, independent-review share, self-merge share, change-request rate | PR reviews | **Hosted** | none | 1 | percentiles, share | [ ] |
| DL-8 | Share of merged PRs with passing checks before merge | Checks and statuses | **Hosted** (GitHub `pr-checks`) | none | 2 | share | [ ] |
| DL-9 | Branch lifetime: median, p90, share over 7 days | Merge commits | **Yes** (`branch_lifetime`; blind to squash and rebase merges) | none | 1 | percentiles | [ ] |
| DL-10 | Integration style: share of work landing directly on the default branch versus through merges | Git history | **Yes** (`integration`) | none | 2 | share | [ ] |
| DL-11 | CI footprint: runs, failed share, days with no runs, workflows in use | CI evidence | **Partial** (config detection locally: `delivery.ci_evidence`; run history with `--hosted`) | none | 1 | share, count band | [ ] |
| DL-12 | Approval waits on deployments | Environment approvals | **Hosted** | none | 3 | percentiles | [ ] |
| DL-13 | Issue flow: median time to resolve, stale-backlog share, reopen rate, first response | Issue tracker | **Hosted** (GitHub issues, Azure Boards, Jira, GitLab, YouTrack adapters) | none | 2 | percentiles, share | [ ] |
| DL-14 | Work mix: innovation, KTLO, maintenance, tests, docs, chores | Commit and file rules | **Yes** (`delivery.work_mix_estimate`, estimated from fixed rules; reviewed quarterly labels are a separate overlay) | none; label as "estimated" | 1 | share | [ ] |
| DL-15 | Commit size: median lines, share of large commits | Git history | **Yes** (`commit_size`) | none | 2 | percentiles, share | [ ] |
| DL-16 | Throughput per active developer (commits, lines changed) | Developer activity | **Yes** (derivable; Git accounts are not headcount) | Use team size (CD-5) as the denominator when given | 2 | band | [ ] |

## 8. Team and collaboration

| ID | Metric | Inputs | Captured today | To produce it | Tier | Shape | Track? |
|---|---|---|---|---|---|---|---|
| TM-1 | Active contributors in the last 90 days | Git authors | **Yes** (`people.active_last_90_days`; in preview as a count band) | none | 1 | band | [ ] |
| TM-2 | Bus factor and top-author share | Git history | **Yes** (`people`) | none | 1 | band, share | [ ] |
| TM-3 | Single-author module share (knowledge concentration) | Per-module authorship | **Yes** (`insights.knowledge`) | none | 1 | share | [ ] |
| TM-4 | Share of lines last touched by contributors who have gone inactive | Git history | **Yes** (`people.inactive_author_line_share`) | none | 2 | share | [ ] |
| TM-5 | Working pattern: after-hours share, weekend share, longest gap, active-week share | Commit timestamps | **Yes** (`cadence`). Sensitive: can read as overtime | Submit only as bands; consider omitting by default | 3 | share | [ ] |
| TM-6 | Contributor tenure and churn: new versus departed contributors per quarter | Developer timeline | **Partial** (monthly commits per pseudonymous developer exist; no summary) | Exporter computes new/departed counts | 2 | count band | [ ] |
| TM-7 | Rework: self-rework, rework by others, long-lived share, median line survival | Line-ownership replay | **Yes** (`developer_activity.rework`, 21-day window by default) | Submit project-level shares only | 1 | share | [ ] |
| TM-8 | Team composition: developers, QA, managers, data science, UI/UX | Questionnaire | **Q** (#164) | none beyond #164 | 1 | count bands | [ ] |
| TM-9 | Ratios: developers per QA, developers per manager, specialist share | TM-8 | **Q** (derived from #164) | none | 2 | ratio band | [ ] |
| TM-10 | Review load per developer | PR reviews | **Partial** (`--hosted`; reviewers are pseudonymised) | Exporter | 3 | percentiles | [ ] |
| TM-11 | Time-zone spread of the team | Commit time-zone offsets | **No** (not collected; privacy-sensitive) | Optional coarse spread only; consider asking instead (CD-19) | 3 | band | [ ] |

## 9. Documentation and process artefacts

| ID | Metric | Inputs | Captured today | To produce it | Tier | Shape | Track? |
|---|---|---|---|---|---|---|---|
| DC-1 | Documentation share of lines | File classification | **Yes** (composition) | none | 2 | share | [ ] |
| DC-2 | Entry-point documentation: README, setup, contributing | File presence and content checks | **Yes** (`documentation.entry_points`) | none | 1 | level | [ ] |
| DC-3 | Community files: LICENSE, SECURITY.md, CONTRIBUTING, CODEOWNERS, CHANGELOG, ADRs | File presence | **Partial** (GitHub community profile with `--hosted`; local file presence not summarised) | Add a local presence checklist | 2 | flags | [ ] |
| DC-4 | Documentation freshness: docs changed relative to code | Git history | **No** (derivable) | New history metric | 3 | share | [ ] |

## 10. Architecture

| ID | Metric | Inputs | Captured today | To produce it | Tier | Shape | Track? |
|---|---|---|---|---|---|---|---|
| AR-1 | Module dependency cycles (production imports only): count and largest cycle | Static import graph | **Yes** (`insights.module_graph.cycles`) | none | 1 | count band | [ ] |
| AR-2 | Hidden coupling: file pairs that change together without a static link | Co-change history | **Yes** (`insights.hidden_coupling`) | none | 2 | count band | [ ] |
| AR-3 | Change hotspots: concentration of recent change in complex files | Churn times complexity | **Yes** (`insights.hotspots`) | Submit concentration share only, never paths | 2 | share | [ ] |
| AR-4 | Module count and size distribution; largest-module share | Module graph | **Partial** (graph captured; no summary) | Exporter | 2 | band | [ ] |
| AR-5 | Layering violations | Layer rules | **Partial** (`layering_notes`; no rule set to compare against) | Needs user-defined layers; likely out of scope | 3 | count band | [ ] |

## 11. AI adoption

| ID | Metric | Inputs | Captured today | To produce it | Tier | Shape | Track? |
|---|---|---|---|---|---|---|---|
| AI-1 | AI-attributed commit share (lower and upper bound) | Trailers, footers, AI bot authors | **Yes** (`ai_attribution.commits`) | none | 1 | share range | [ ] |
| AI-2 | AI-attributed code at HEAD and lines added (lower and upper bound) | Bounded blame | **Yes** (`ai_attribution.code_at_head`, `lines_added`) | none | 1 | share range | [ ] |
| AI-3 | AI-attributed pull-request share | PR metadata | **Hosted** (`ai_attribution.pull_requests`) | none | 2 | share range | [ ] |
| AI-4 | Rework of AI-attributed code versus human-authored code | Join of the rework line-ownership replay with AI attribution | **No** (both inputs exist; no join yet) | New derived metric | 2 | share pair | [ ] |
| AI-5 | Test discipline of AI-attributed versus other commits | Join with TS-2 | **No** | New derived metric | 3 | share pair | [ ] |
| AI-6 | Assistant mix (which tools) | Assistant table matches | **Partial** (matched internally; not exported, and assistant names are excluded from the preview by design) | Only if the team wants it; submit as a coarse category set | 3 | category shares | [ ] |
| AI-7 | Declared AI policy and tooling | Questionnaire | **Q** | Q: "Does your team use AI coding assistants? (none, individual use, team-wide, policy-restricted)", to put the attribution ranges in context (attribution undercounts when assistants leave no trace) | 1 | category | [ ] |

## 12. Business-normalised metrics (need the #164 answers)

These combine measured values with the questionnaire. They are the reason ARR and team size are included in the blinded payload by default, as bands.

| ID | Metric | Inputs | Captured today | To produce it | Tier | Shape | Track? |
|---|---|---|---|---|---|---|---|
| BZ-1 | ARR per developer (product and company) | ARR, developer headcount | **Q** | #164 | 1 | band | [ ] |
| BZ-2 | KLOC per developer; commits per developer | Size, headcount | **Q** | #164 | 2 | band | [ ] |
| BZ-3 | Software density: ARR per KLOC | ARR, size | **Q** | #164; interpret with care (not a quality or value measure) | 3 | band | [ ] |
| BZ-4 | KTLO and maintenance share by ARR band and by product age | Work mix, ARR, age | **Q** | #164 | 1 | share | [ ] |
| BZ-5 | Rework, bus factor and test discipline by team-size band | Section 8 metrics, headcount | **Q** | #164 | 1 | share | [ ] |
| BZ-6 | Quality and security levels by product-age band | Section 3 and 5 metrics, age | **Partial** (age inferred; **Q** to confirm) | #164 | 2 | level | [ ] |
| BZ-7 | Support load per ARR (tickets per week per $1M ARR) | Support tickets, ARR | **Hosted** + **Q** | Zendesk adapter (#111) plus #164 | 3 | band | [ ] |
| BZ-8 | Engineering cost per developer or per KLOC | Cost data | **No** | Q: very sensitive; recommend not collecting | 3 | band | [ ] |

## 13. Support operations (Zendesk adapter, #111)

| ID | Metric | Inputs | Captured today | To produce it | Tier | Shape | Track? |
|---|---|---|---|---|---|---|---|
| SP-1 | Ticket volume per week; created versus solved | Zendesk export or search | **Hosted** (adapter merged; no live check yet) | none | 2 | band | [ ] |
| SP-2 | Status mix and age of unsolved tickets | Same | **Hosted** | none | 2 | share, percentiles | [ ] |
| SP-3 | First-reply time and resolution time: median and p90 | Ticket metrics | **Hosted** (calendar minutes only) | none | 2 | percentiles | [ ] |
| SP-4 | Reopen rate | Ticket metrics | **Hosted** | none | 3 | share | [ ] |
| SP-5 | Customer satisfaction (CSAT) | Zendesk satisfaction ratings | **No** | Add to the adapter (aggregate counts only) | 3 | share | [ ] |
| SP-6 | Support load per developer | SP-1, TM-8 | **Hosted** + **Q** | Exporter | 3 | band | [ ] |

## 14. Websites (website assessment)

| ID | Metric | Inputs | Captured today | To produce it | Tier | Shape | Track? |
|---|---|---|---|---|---|---|---|
| WB-1 | Lighthouse category scores: performance, accessibility, best practices, SEO, by device | Local Lighthouse | **Yes** (website results) | none | 1 | band | [ ] |
| WB-2 | Lab Core Web Vitals: LCP, CLS, TBT, FCP, Speed Index, by device | Local Lighthouse | **Yes** (`metrics`) | none | 1 | percentiles | [ ] |
| WB-3 | Field data (CrUX) for page and origin | PageSpeed Insights | **Yes** (opt-in `--pagespeed`; missing field data is unavailable, not zero) | none | 2 | percentiles | [ ] |
| WB-4 | axe violations by severity per page; rule mix | Local axe | **Yes**, with the new "why flagged" detail | none | 1 | count band | [ ] |
| WB-5 | Page weight, request count, third-party share | Lighthouse detail items | **No** (not extracted) | Extract bounded numeric totals only (no URLs) | 3 | band | [ ] |
| WB-6 | Security headers and TLS posture | Response headers | **No** | New check | 3 | flags | [ ] |
| WB-7 | Site type | Questionnaire | **Q** | Q: marketing site, web app, e-commerce, content/media, other (cohorts for WB-1 to WB-4) | 2 | category | [ ] |

## 15. Scanner operations (for calibrating the service, not product benchmarks)

| ID | Metric | Inputs | Captured today | To produce it | Tier | Shape | Track? |
|---|---|---|---|---|---|---|---|
| OP-1 | Scan duration by size, language and hardware | Timing | **Yes** (`scan_timing`; in preview as bands) | none | 2 | band | [ ] |
| OP-2 | Analysis completeness: completed, partial, failed, skipped counts | Analyzer status | **Yes** (in preview) | none | 1 | counts | [ ] |
| OP-3 | Optional tool and feature adoption (SonarQube, hosted, LLM review) | Run configuration | **Yes** | Submit as flags | 3 | flags | [ ] |

---

## 16. Additions we would need

### 16.1 Pre-flight questionnaire (extends #164)

Already in #164: ARR (product and company, with currency), development team size by role (managers, developers, QA, data science, UI/UX) and product age (optional; inferred from the first commit when blank). Suggested additions, each optional and bandable:

| Q | Question | Used by | Sensitivity | Tier |
|---|---|---|---|---|
| Q-1 | Product type (single choice) | CD-7 and every cohort | Low | 1 |
| Q-2 | How the product reaches users and how often (continuous deploy, scheduled releases, app store, packaged/on-prem, library) | CD-11, DL-1, DL-2 | Low | 1 |
| Q-3 | Customer type: B2B, B2C, internal, public sector, mixed | CD-8, SP-x | Low | 2 |
| Q-4 | Industry (coarse list) | CD-9 | Low | 2 |
| Q-5 | Compliance regimes in scope (multi-select) | CD-10, SC-x | Low | 2 |
| Q-6 | Do you use AI coding assistants? (none, individual, team-wide, restricted by policy) | AI-1 to AI-3 context | Low | 1 |
| Q-7 | Greenfield, mature, legacy or re-platforming | CD-15, BZ-4 | Low | 2 |
| Q-8 | Number of repositories or services in the product | CD-12 | Low | 2 |
| Q-9 | Self-reported test coverage from CI (flagged as self-reported) | TS-3 fallback | Low | 1 |
| Q-10 | Incidents caused by releases in the last 90 days; median time to restore (optional) | DL-4, DL-5 | Medium | 2 |
| Q-11 | Methodology (Scrum, Kanban, other) | CD-14 | Low | 3 |
| Q-12 | Contractor share band | CD-16 | Medium | 3 |
| Q-13 | Company employee band and stage | CD-18 | Medium | 3 |
| Q-14 | Open or closed source | CD-17 | Low | 2 |
| Q-15 | Region (continent) | CD-19 | Low | 3 |
| Q-16 | Website type (only when a website assessment is part of the run) | WB-7 | Low | 2 |
| Q-17 | ARR basis: fiscal year, currency, recurring-only | CD-6 comparability | Low | 1 |

Handling notes for the amended #164 definition: every answer skippable ("prefer not to say" simply omits that cohort attribute); answers stored locally, outside the scanned project; ARR, headcount and age submitted as bands and shown in the benchmark preview before anything is uploaded; excluded from agent bundles, support packages, hosted integrations and LLM calls unless explicitly included (per the decision recorded on #163 and #164).

### 16.2 Automated collection

| A | Addition | Enables | Online? | Effort | Privacy note |
|---|---|---|---|---|---|
| A-1 | Parse a supplied coverage artifact (lcov, Cobertura, JaCoCo) with provenance | TS-3 | No | M | Percentage only |
| A-2 | Test-case counting per language | TS-4 | No | M | Counts only |
| A-3 | Comment and docstring density per language | QL-6 | No | M | Counts only |
| A-4 | Comment marker counts (TODO, FIXME, HACK) | QL-9 | No | S | Counts only, never text |
| A-5 | Native clone detection, or surface SonarQube's duplication | QL-7, QL-8 | No | L / S | Share only |
| A-6 | OSV advisory published date; compute exposure window | SC-3 | Already online | S | Dates only |
| A-7 | Dependency freshness and deprecation lookup (opt-in) | DP-3, DP-5 | **Yes**: sends package names | M | Same posture as the OSV and license lookups; must be opt-in and documented |
| A-8 | Supply-chain hygiene checks: pinned CI actions, SBOM present, signed commits and tags | SC-13 | No | S to M | Flags only |
| A-9 | Lockfile and pinning summary | DP-4 | No | S | Flags |
| A-10 | Per-metric distribution summaries in the benchmark exporter (function length, nesting, branching, file size, module size) | QL-1 to QL-4, SZ-6, AR-4 | No | M | Percentiles only, no paths |
| A-11 | Developer tenure and churn summary | TM-6 | No | S | Counts only |
| A-12 | Join rework with AI attribution | AI-4, AI-5 | No | M | Share pairs only |
| A-13 | Normalise optional-tool findings and IaC rule hits per KLOC | QL-10, SC-12 | No | S | Counts |
| A-14 | Website page weight, request count, third-party share, security headers | WB-5, WB-6 | No | M | Numeric totals only |
| A-15 | Zendesk CSAT counts | SP-5 | Hosted | S | Aggregate only |
| A-16 | Local community-file presence checklist | DC-3 | No | S | Flags |

Effort: S = about a day, M = a few days, L = a week or more. These are rough and need the owners' review.

---

## 17. Proposed starter set (for discussion)

If the team wants a small, defensible first release, these are the Tier 1 items that are already captured or need only exporter work. They cover every cohort dimension that #164 will supply and avoid anything sensitive or easily misread.

- **Cohorts:** CD-1, CD-2, CD-3, CD-4, CD-5, CD-6, CD-7, CD-11, CD-20
- **Quality (per language):** QL-1, QL-2, QL-3, QL-4, QL-5
- **Testing:** TS-1, TS-2, TS-3 (artifact plus the self-reported fallback), TS-9
- **Security:** SC-1, SC-5, SC-6, SC-8, SC-11 (hosted users)
- **Delivery:** DL-1, DL-6, DL-7, DL-9, DL-11, DL-14
- **Team:** TM-1, TM-2, TM-3, TM-7, TM-8
- **AI adoption:** AI-1, AI-2, AI-7
- **Business-normalised:** BZ-1, BZ-4, BZ-5
- **Docs and architecture:** DC-2, AR-1
- **Web (when assessed):** WB-1, WB-2, WB-4
- **Scanner health:** OP-2

Add Tier 2 once the ingestion service and cohort minimums have proven out.

## 18. Cautions on interpretation

Each of these should be stated beside the metric wherever a ranking is shown.

- **Rework** reflects review, refactoring and iteration as well as mistakes. It is not a performance score.
- **AI attribution** measures declared and attributable AI authorship, not true AI involvement; assistants that leave no trace and squash merges that drop trailers make it an undercount. A project that asks its team not to add trailers will rank low.
- **Branch lifetime** is blind to squash and rebase merges. **Work mix** is estimated from fixed rules, not from reviewed labels.
- **Commits, lines and PRs per developer** are easy to game and are not productivity. Git accounts are not headcount.
- **DORA-style metrics** here are proxies from Git and CI (PR cycle time, CI recovery time), not production lead time or incident recovery.
- **Advisory counts** are conditional version matches, not proof of exploitability. Counts grow with dependency count, so compare per 100 dependencies.
- **After-hours and weekend shares** can be read as overtime; they depend on time zones and should be opt-in and banded if kept.
- **Percentiles are only as good as the cohort.** Skewed or tiny cohorts (a language with few submissions) must say "not enough comparable projects yet".

## 19. Decisions needed from the review

1. Which IDs are tracked (mark the **Track?** column), and which tier is in the first release.
2. Which questionnaire additions (Q-1 to Q-17) go into the amended #164 definition, and which answers are required to get a ranking at all (suggest only CD-2 size and the primary language).
3. The minimum cohort size before a percentile is released, and the banding scheme for each shape (suggested starting points: shares to 5 percentage points, counts to logarithmic bands, durations to the existing time bands).
4. Whether team-pattern metrics that can read as surveillance (TM-5, TM-10, TM-11) are excluded outright or opt-in.
5. Whether to accept self-reported values (TS-3 fallback, Q-10) beside measured ones, and how to label them.
6. Whether hosted-integration metrics (section 7 and 13) are in scope for the first release, given most users will run local-only.
7. Whether the online freshness lookup (A-7) is acceptable as an opt-in, given it sends package names.
8. Who owns the metric definition versions and how a definition change is announced to submitters.
