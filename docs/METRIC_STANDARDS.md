# CodeSpyglass metric standards

**Standards version:** `1.4` (structured developer activity and decoder identity provenance; existing metric IDs retain their meanings)
**Applies to:** language bundles, local analyzers, hosted adapters, dependency analyzers, and report renderers.

Research notes informing these conventions are in [`docs/research/`](research/README.md), especially the [maintainability and code-quality review](research/SOFTWARE_QUALITY_AND_MAINTAINABILITY.md), [delivery/review research](research/DELIVERY_AND_REVIEW.md), and [frontend accessibility/usability/performance research](research/FRONTEND_ACCESSIBILITY_USABILITY_PERFORMANCE.md). These sources inform metric selection and caveats; they do not by themselves validate CodeSpyglass's implementations.

This document defines how CodeSpyglass names, calculates, and reports measurements. A metric is a reproducible measurement or detection rule; an interpretation is a reviewer conclusion based on one or more metrics. Keep those separate. Every metric record must identify its method, inputs, evidence, applicability, and limitations. Never convert unavailable evidence into zero, and do not compare unlike language implementations as if they were equivalent. The catalog includes security signals, observability evidence, standards usage, application-layer context, and data-layer evidence. These are review aids, not certifications or substitutes for specialist security, privacy, legal, or architecture review.

## Metric definition record

Each contributed metric must have a stable namespaced ID (for example, `inventory.loc.physical_nonblank` or `complexity.cyclomatic.python_ast`) and document:

| Field | Required meaning |
|---|---|
| ID and name | Stable machine ID and human-readable label. Do not recycle IDs for changed definitions. |
| Definition | Exact formula or deterministic detection rule, including the unit and aggregation method. |
| Inputs | Files, parsed syntax, Git metadata, API fields, manifests, or external data used. |
| Applicability | Languages, file types, providers, time window, and supported versions. |
| Evidence | Relative path and line/range, structured counts, API object reference, or advisory source; never source excerpts or secrets by default. |
| Status | `completed`, `partial`, `skipped`, or `failed`, with zero distinct from unavailable. |
| Unknown behavior | Conditions that prevent a value and how they are represented. |
| Caveats | Known accuracy limits, heuristics, parser/tool version, and interpretation warnings. |
| Example | At least one small synthetic input and its expected result, including unknown/unsupported where relevant. |
| Provenance | Tool/rule version and authoritative references for non-obvious language/provider semantics. |

Use `null`/missing value plus a reason for unavailable values; never encode unavailable as `0`, `false`, or an empty list that could be mistaken for a completed measurement. A completed count of zero is valid and should carry completed status. Partial results must say which inputs or pages were omitted.

## Shared metric catalog

These definitions are the project-wide baseline. A language bundle may declare that a metric is supported, unsupported, or partially supported, but it must not silently redefine the shared ID. A language-specific implementation may use a namespaced submetric where semantics differ.

### Inventory and language metrics

| ID | Definition | Example | Caveat / unknown behavior |
|---|---|---|---|
| `inventory.files.count` | Number of discovered files in scope, grouped by detected language and file status. | Three `.py` files plus one unknown extension gives Python=3, unknown=1. | Exclusions and unreadable files must be explicit; this is not a measure of project size by itself. |
| `inventory.bytes` | Byte length of each discovered file as read from the filesystem. | A 12-byte file reports 12, including line endings. | If stat/read fails, value is unavailable with a reason. |
| `inventory.loc.physical_nonblank` | Count physical lines whose decoded content contains a non-whitespace character; this project calls it LOC. | `x=1\n\n` gives LOC=1, blank lines=1, physical lines=2. | Not comment-aware or executable LOC. Binary files have no line count. Recognized ML tokenizer tables (a known tokenizer filename plus a measured token-table line shape; see the file classification contract in OUTPUT_SCHEMA.md) report LOC 0 while keeping their physical and blank line counts. |
| `inventory.lines.physical` | Number of physical lines under the documented newline policy; a final newline terminates the last line but does not create an extra line. | `a\nb\n` gives 2; `a\nb` gives 2. | Language bundles must reuse the shared policy; decoding failure is partial/unavailable, not guessed. |
| `inventory.lines.blank` | Physical lines containing only whitespace. | `\t\n` contributes one blank line. | Must use the same decode/newline policy as LOC. |
| `language.files.detected` | Language chosen by a declared filename/extension mapping and precedence rule. | `.py` maps to Python; `.h` maps to the combined C/C++ inventory category without resolving the variant. | Detection is not evidence that every file parses or is supported by every metric. |

File classification has its own versioned filename/path rules, separate from
language detection and parser capabilities. Each file has one purpose/origin
category and a recognized format or an explicit unknown. Categories reconcile to
all inventoried files, bytes and LOC at both system and project scope. Classified
source-code LOC includes only the `source_code` category; it is a descriptive
composition total, not a substitute for each analyzer's applicability or parsed
coverage denominator. Recognizing JSON, YAML, HTML, CSS or a lockfile does not
claim that an analyzer assessed its contents. See [the classification contract](OUTPUT_SCHEMA.md#file-classification-contract-10).

Dependency inventory identity includes ecosystem, normalized package identity,
version and version kind. Identical pnpm package/snapshot variants and coordinates
from multiple manifests count once while retaining every contributing
`source_paths` entry. License lookup eligibility requires an exact supported
registry version. Local/workspace/Git/tarball/custom-registry references remain
explicit non-registry records with redacted selectors and are excluded from
public registry lookups. Report eligible versions, returned metadata and usable
license identifiers separately; missing metadata is not proof of no license.

### Developer activity evidence

The separate `developer_activity` v1 contract attributes selected local-HEAD
commit records to exact normalized Git author pairs; timestamps use the UTC
committer date. Monthly and repository/developer commit sums reconcile with
collected commit totals. Separate repositories can contain shared history, so
their sum is repository-commit observations, not a globally distinct commit set.
Generic report labels do not identify verified people or employee headcount.

Changed areas are deterministic directory-prefix proxies. A commit touching
several areas counts once per area; those counts overlap. File-change entries
count repeated touches. Numeric additions/deletions count known text changes;
binary entries retain a separate count and have unknown line changes. Generated,
documentation and dependency files can contribute unless excluded. These values
do not measure time spent, effort, productivity, expertise or current ownership.

Unknown/failed repository totals remain null, partial history keeps its scope and
reason, and zero means a completed observed zero within that scope. Alias numbers
are fixed only within one report. Decoder handles require a GitHub association
for the same sample commit or an explicit canonical Git identity mapping; names
and email fragments do not establish accounts. See [the developer contract and
limits](DEVELOPER_ACTIVITY.md).

### Code quality and complexity metrics

| ID | Definition | Example | Caveat / unknown behavior |
|---|---|---|---|
| `complexity.cyclomatic.<language>` | For a supported parser, count independent control-flow paths using a documented AST/CFG rule and baseline. | A function with one `if` and no other branches has complexity 2 under the common baseline of 1. | Name the parser and version; syntax errors are partial. Do not approximate by counting keywords in text. Cross-language comparison requires equivalent constructs and parser behavior. |
| `complexity.function_length.<language>` | Physical source lines from function declaration through its final body line, inclusive, under the bundle's parser rule. | A declaration on line 10 ending line 14 has length 5. | This includes blank/comment lines unless an explicitly separate metric says otherwise. |
| `complexity.nesting_depth.<language>` | Maximum nested control-structure depth within a declared scope; state which constructs increment depth. | `if` containing `for` has depth 2. | A parser's grammar coverage limits applicability; do not infer depth from indentation alone unless the language definition explicitly warrants it. |
| `quality.smell.<rule_id>` | Count or list instances matching a documented deterministic rule, with each instance tied to evidence and rule version. | A configured rule detects a deprecated API call at `src/a.py:42`. | Smell names are not universal quality judgments. Include false-positive risks and never emit source text by default. |

### Security analysis metrics

Security rules must be language- and framework-aware, cite the rule/source/version, and distinguish a syntactic match from an exploitable vulnerability. Prefer established static analyzers where practical; CodeSpyglass rules must not claim general SAST coverage from a handful of patterns. Do not execute scanned code. Never emit matched secret values or source excerpts.

| ID | Definition | Example | Caveat / unknown behavior |
|---|---|---|---|
| `security.code.findings.<rule_id>` | Instances of a named, versioned static rule over supported syntax/frameworks, with severity attributed to the rule source and evidence locations. | Python AST rules flag `yaml.load()` without a loader, `tempfile.mktemp()`, Requests `verify=False`, or MD5/SHA-1 hash constructors, citing official security warnings. | Finding does not establish input trust, security-sensitive use, reachability, or exploitability. MD5/SHA-1 may be used for non-security checksums; honor explicit `usedforsecurity=False`. Report parser/version, confidence, source rule, and supported language/framework. Parse errors or unsupported syntax produce partial status. |
| `security.exposed_secrets` (formerly planned as `security.secret.patterns`) | Local detection of documented credential formats (confirmed patterns) and secret-named or high-entropy literals (heuristics) in inventoried text files and lines added in recent Git history; output only rule ID, category, confidence, relative path/line, commit, flags and a per-scan keyed fingerprint. | A synthetic token-like value matches a specific provider rule; report the rule and location, never the value. | Runs by default because it is local and stores no value or fragment; `--secret-history-commits 0` skips history and omitting the security section skips the review. Only a value that itself shows evidence is rated; a value found by name alone is listed to check. Test/example/placeholder/default marking is a guess. No match does not prove no secrets exist. See [security analysis](SECURITY_ANALYSIS.md#secrets-and-cryptography-review). |
| `security.cryptography` | Inventory of cryptographic algorithms, key sizes, modes, TLS settings and key/certificate files, with weak/deprecated use and quantum-vulnerable public-key use reported as separate categories from a versioned, dated rule catalogue. | `rsa.generate_private_key(key_size=1024)` is weak; `KeyPairGenerator.getInstance("EC")` is quantum-vulnerable and goes in a migration plan. | Line-based API/setting matches; data flow, defaults and protected data are unknown. Only file types the project uses are reported. Pack rules that already flag MD5/SHA-1 or TLS verification are referenced, not double counted. |
| `security.web.input_to_sink.<rule_id>` | A supported data-flow rule identifies an untrusted input path reaching a sensitive sink without a recognized guard/sanitizer. | Request parameter flows to SQL execution in a supported framework. | Requires framework/model coverage and usually interprocedural analysis. If the tool cannot establish flow, do not report it as a confirmed vulnerability. |
| `security.config.exposure.<rule_id>` | Detect an explicit risky configuration pattern (for example, permissive CORS or debug mode) in a recognized config context. | Production config sets debug mode to true. | Environment-dependent configuration may make the effective value unknown; report file/context and avoid severity claims without deployment context. |

### Application context, observability, and standards

Code location should be contextualized using declared framework/project configuration and evidence-backed path/role classification. A UI directory is a clue, not proof that all code in it is frontend. Report confidence and `unknown` when a role cannot be established. Where useful, calculate the same metric separately for frontend, business logic, and data-access layers only when file classification coverage is disclosed.

| ID | Definition | Example | Caveat / unknown behavior |
|---|---|---|---|
| `architecture.layer.classification` | Classify files/modules as frontend/UI, business/domain logic, data access/storage, configuration/infrastructure, or unknown using declared rules and evidence. | CodeSpyglass `codespyglass.application_layer.path_rules` v1.0 identifies `.tsx` files as frontend and SQL files as data access; domain paths are medium-confidence clues. | Show rule ID/basis and classified/total denominator. Path/extension names are heuristics; conflicting and unsupported cases remain unknown. CodeSpyglass's denominator currently includes every inventoried file, including documentation, assets, and binary files. |
| `observability.logging.usage` | Detect recognized logging dependency/configuration evidence and supported Python logging call sites as distinct evidence types. | `structlog` is declared, `logging.yaml` is present, and `logger.info` is called in a Python module; each is separately labeled. | Dependency/config/call presence does not prove logs are useful, safe, retained, or emitted in production. This initial implementation does not inspect log payloads or establish PII safety. |
| `observability.tracing.usage` | Detect selected tracing dependencies/config artifacts and supported Python tracing call sites as distinct evidence types. | OpenTelemetry SDK dependency and `start_as_current_span` call appear as separate records. | Library dependency alone is weaker evidence than calls. Do not infer end-to-end trace coverage; current source call-site support is limited to selected Python APIs. |
| `observability.audit.usage` | Detect supported explicit audit-event call-name candidates separately from general application logs. | A call named `record_audit_event` is reported by path/line and API name without arguments. | This initial rule uses naming conventions only; it does not verify event semantics or completeness, tamper resistance, retention, or regulatory compliance. Other languages and audit schemas/configuration remain unsupported. |
| `observability.usage_tracking.usage` | Detect selected usage analytics dependencies and supported Python call sites as distinct evidence types. | A `posthog` dependency and `posthog.capture` call are reported without the event payload. | Usage tracking can involve personal data; report presence and evidence, not legal compliance or user consent. Do not collect event payloads. |
| `standards.usage.<standard>` | Detect explicit evidence of a relevant standard, protocol, schema, or conformance artifact (for example OpenAPI, OAuth/OIDC, SAML, WCAG tooling/config, OpenTelemetry, SQL migration conventions). | `oauth2.yaml`, `.well-known/openid-configuration`, `saml-metadata.xml`, or a protocol client dependency is reported as a filename/dependency clue. | File/package presence does not prove protocol use or conformance. Record evidence kind (declaration, dependency, call site, validation result) and version when available. |
| `frontend.accessibility.source_evidence.<rule_id>` | Detect source-level accessibility rules only when a supported parser and documented criterion mapping are available. | `FRONTEND-ACCESSIBILITY-HTML-IMG-ALT-001` flags a static HTML `img` with none of `alt`, `aria-label`, `aria-labelledby`, or `title` for review against WCAG 2.2 SC 1.1.1 / W3C F65. `FRONTEND-ACCESSIBILITY-HTML-FORM-NAME-001` flags native `input` (excluding hidden/button/submit/reset), `select`, or `textarea` controls without a recognized wrapping/explicit `label`, `aria-label`, `aria-labelledby`, or `title`; image inputs may use `alt`. This candidate maps to WCAG 2.2 SC 4.1.2 / W3C F68. `FRONTEND-ACCESSIBILITY-HTML-IMAGE-LINK-NAME-001` flags a static anchor with image content but no text or recognized name clue; it maps to WCAG 2.2 SC 2.4.4 / 4.1.2 and W3C F89. | Static `.html`/`.htm` only. These are review candidates, not conformance findings. The form rule does not resolve `aria-labelledby` targets, judge name quality, inspect button text, fieldset/group context, dynamic markup, JSX/templates, or rendered behavior. A placeholder alone is not counted as a name. A programmatic name does not establish that a visible label or instructions are provided to users; manually review visible-label expectations under SC 3.3.2. The image-link rule does not model SVG-only links, CSS-generated content, or all descendant naming mechanisms, and may overlap with the image alternative rule. See [WCAG 2.2 SC 1.1.1](https://www.w3.org/WAI/WCAG22/Understanding/non-text-content.html), [W3C F65](https://www.w3.org/WAI/WCAG22/Techniques/failures/F65), [WCAG 2.2 SC 4.1.2](https://www.w3.org/WAI/WCAG22/Understanding/name-role-value.html), [W3C F68](https://www.w3.org/WAI/WCAG22/Techniques/failures/F68), [W3C F89](https://www.w3.org/WAI/WCAG22/Techniques/failures/F89), and [W3C H44](https://www.w3.org/WAI/WCAG22/Techniques/html/H44). |
| `frontend.accessibility.testing.evidence` | Detect selected accessibility-specific dependencies/configuration, axe/Pa11y call patterns in conventional test files, and explicit axe/Pa11y/package-script/build-target/script-file/action/reusable-workflow candidates in recognized CI configuration. | An `axe-core` dependency, `checkA11y()` call in a spec, and `corepack pnpm --filter ui run test:accessibility` workflow command are distinct evidence items. | Test-call and CI recognition are line-pattern based, language-limited, and resource-bounded. They do not establish workflow activation, test pass/failure, page/component coverage, or conformance. API/command labels and locations are reported; source lines and command arguments are omitted. |
| `frontend.usability.testing.evidence` | Detect files/paths explicitly named for usability/user research, user testing, task scripts/scenarios/analysis, interview guides/notes, surveys, moderated/unmoderated tests, research/study plans/briefs, participant screeners, or journey maps. | A user-task script, interview guide, and moderated-test plan are reported by their names/paths. | Initial implementation uses path/filename clues only and never reads these document contents. Artifacts do not prove representative participants, a completed study, successful task completion, or user satisfaction. Do not infer usability from source structure alone. |

### Data-layer and database metrics

Report database technologies from dependencies, connection/configuration references, ORM imports/models, migrations, and query APIs as separate evidence. The initial analyzer covers selected dependency names, selected Python imports, known configuration filenames, migration-directory paths, selected Python ORM declarations, line-pattern SQL column declarations, and explicit tenant keywords on common `filter`/`filter_by` calls. It reports SQL `ENABLE ROW LEVEL SECURITY` and `CREATE POLICY` statements as lexical evidence only. It does not read configuration values or establish runtime use. Tenant identifier, filter, and policy matches do not prove complete or safe tenant scoping. Selected JSON, array, vector, text, binary, and file-reference field declarations provide storage-shape clues, not workload evidence. Floating-point ORM/SQL fields assigned to monetary-looking names are flagged only as precision/rounding review candidates. SQL is not parsed with a dialect-aware parser; comments, multiline SQL, dynamic statements, and dialect variants may cause misses or false matches. Inferring tenant isolation or storage suitability requires broader design context; CodeSpyglass may report evidence and review questions, but must not pronounce a design “single-tenant,” “multi-tenant,” or “wrong database” from a name alone.

| ID | Definition | Example | Caveat / unknown behavior |
|---|---|---|---|
| `data.database.technology` | Distinct database engines/services evidenced by dependency, config key/name (value redacted), migration format, driver, ORM dialect, or API usage. | PostgreSQL driver plus migration dialect identify PostgreSQL as configured/evidenced. | Separate declared, configured, and used evidence. Environment-specific secret values are never emitted; an unused dependency is not proof of active use. |
| `data.tenancy.evidence` | Detect explicit tenant model evidence such as tenant/account/org keys, tenant-scoped query filters, row-level security policies, schema/database-per-tenant routing, or isolation tests. | A tenant ID column and a query filter are present; report both evidence items. | State “evidence consistent with …”; absence of a pattern is unknown, not single-tenant. Proving isolation requires end-to-end authorization/query analysis. |
| `data.type.usage.<rule_id>` | Detect a defined mismatch between a domain concept and storage type/precision/constraints, based on explicit schema and code evidence. | A monetary-looking Python ORM or SQL column name assigned a floating-point type prompts a precision/rounding review. | This initial heuristic uses names such as amount, price, cost, balance, total, fee, or payment. It does not establish that the field stores money or that floating point is incorrect. SQL pattern matching is dialect-agnostic and not a full parser. Timestamp policy, units, constraints, and requirements are not assessed. |
| `data.storage.shape.evidence` | Identify evidence about stored/query data shape: relational tables, document/JSON columns, full-text/search indexes, blob/object storage, graph structures, event streams, or vector indexes. | A Python ORM `JSONField` or SQL `JSONB` column declaration is reported as a flexible JSON shape clue. | Current source clues cover selected Python field class names and line-pattern SQL column declarations only. They do not identify the backing engine or actual workload. Flexible JSON in a relational database is not inherently misuse; report workload evidence and tradeoffs as questions, not “wrong database” conclusions. |
| `data.storage.fit.review` | Optional analyst review item comparing observed access pattern/data shape with documented workload requirements and chosen store. | Large unstructured documents repeatedly stored in relational rows may trigger a question about full-text/object storage options. | Requires scale, consistency, query, retention, and operational requirements not usually inferable from source alone. Never score as wrong-fit without those requirements. |

#### Layer-specific context

When reporting a finding or aggregate, include a layer classification only when supported and include the classifier version/rule. Possible context labels include `frontend`, `business_logic`, `data_access`, `infrastructure`, and `unknown`. For example, complexity may be summarized separately as “frontend: 8 supported files, 2 measured functions; business logic: 15 supported files, 11 measured functions; unknown: 4 files.” Do not compare these groups without the measured denominator and parser coverage. Security findings should retain their exact file evidence even when a layer label is added.

### Standalone URL assessment metrics

URL measurements are produced by the separate `codespyglass-web` tool planned in Phase 10. They do not require or imply repository access and must not be mixed into the local source scan schema.

| ID | Definition | Example | Caveat / unknown behavior |
|---|---|---|---|
| `web.accessibility.audit.<tool>.<rule_id>` | Automated finding from a named browser/accessibility tool and version, with URL/page, rule ID, impact as supplied, and DOM location when available. | Lighthouse accessibility audit reports an image without an accessible name on `/pricing`. | Automated checks cover only some WCAG criteria. A passing score is not WCAG conformance; include sampled page/state and manual review gaps. |
| `web.performance.lighthouse.lab.<metric>` | Browser-simulated lab value from a named Lighthouse version, run configuration, device/emulation, and timestamp. | Mobile LCP=2.4s, CLS=0.03, TBT=180ms. | Lab values vary with environment. TBT is a proxy for responsiveness in lab, not field INP. Repeat runs and preserve settings for trend comparisons. |
| `web.performance.resources.<metric>` | Browser-observed initial-page request count, transferred bytes, and resource-category totals from a named run/tool. | 42 requests and 1.8 MB transferred for the tested initial navigation. | Cache state, redirects, service workers, consent banners, and page state affect results. Define whether measurement includes subsequent interactions and third-party requests. |
| `web.performance.core_vitals.field.<metric>` | Field metric distribution (usually p75) from CrUX/other named real-user dataset, page/origin, data window, and device segment. | CrUX p75 LCP=2.1s over a trailing 28-day window. | Data may be unavailable for low-traffic URLs. Report source/window/percentile; field and lab values answer different questions. |
| `web.search_interest.<query>` | Search-interest index for an explicitly supplied topic/query and geography/time window from a named trends source. | A relative interest series for a company/product term over 12 months. | Not a traffic count, rank, website performance metric, or evidence of site quality. Do not attribute interest changes causally to a particular site release. |

### Tests, documentation, and process metrics

| ID | Definition | Example | Caveat / unknown behavior |
|---|---|---|---|
| `tests.files.detected` | Count files/directories matching documented test conventions or manifests. | `tests/test_api.py` is detected by the Python convention. | Detection does not establish tests run, pass, or provide meaningful coverage. |
| `tests.coverage.lines` | Covered executable lines divided by valid executable lines from a supported coverage artifact, multiplied by 100. | 80 covered / 100 valid lines = 80%. | Report artifact format/path and parser; stale, malformed, or unsupported artifacts yield partial/unavailable. Never infer from test file counts. |
| `docs.artifacts.detected` | Count known documentation artifacts under documented name/path rules. | Root README plus two files under `docs/` gives 3 artifacts. | Presence does not establish accuracy, completeness, or readership. |
| `process.artifacts.detected.<kind>` | Boolean/count of named configuration artifacts for a process capability (CI, PR template, CODEOWNERS, branch policy, build/test config). | `.github/workflows/test.yml` is evidence of a CI configuration artifact. | Say “artifact detected”; do not claim process is followed or effective. Unknown naming conventions are not absence. |
| `process.review.events.<provider>` | Count provider-returned review events in a declared target and time window. | 12 PRs have 9 recorded review events in the selected interval. | Provider semantics, permissions, hidden/deleted records, pagination cap, and window must be reported; event count does not establish review quality. |

### Developer activity and concentration metrics

| ID | Definition | Example | Caveat / unknown behavior |
|---|---|---|---|
| `activity.commits` | Number of observed commits attributed under a declared identity and date policy. | 20 observed commits in UTC year 2025. | Shallow history, caps, aliases, bot accounts, and author/committer choice affect counts. Never call this productivity. |
| `activity.changed_files` | Number of file-change records reported by the selected history/API method. | Git numstat shows 35 changed-file records. | Merge and rename semantics vary; define method and deduplication. Not equivalent to unique repository files. |
| `activity.author_share` | Commits for one normalized identity divided by all observed commits in the same scope/window. | 40 of 100 commits = 0.40 share. | Report pseudonymous IDs or aggregates by default; no individual performance inference. |
| `activity.concentration.max_share` | Maximum `author_share` over identities in the selected scope/window. | Shares 0.4, 0.3, 0.3 yield max share 0.4. | State identity normalization and history completeness. This is an exposure signal, not a key-person conclusion by itself. |

### Dependency, security, and license metrics

| ID | Definition | Example | Caveat / unknown behavior |
|---|---|---|---|
| `dependencies.packages.resolved` | Count of unique ecosystem/name/version coordinates parsed from supported resolved lock data. | Two lockfile coordinates produce count 2. | Manifest-only constraints are not resolved versions; duplicate/source handling must be documented. |
| `security.advisories.matches` | Count/list of advisory records returned for resolved package coordinates by a named database/tool and database mode. | OSV returns one advisory for `pkg@1.2`. | No match means only “none returned by this source/mode at scan time,” not “secure.” Record source, mode, and freshness if known. |
| `security.advisory.affected` | Whether the resolved version is in an affected range according to the source's supplied range semantics. | Scanner reports `affected=true` and fixed version `1.3`. | Preserve upstream events/provenance; do not reinterpret ranges unless a tested parser is documented. |
| `license.declaration` | License expression/string explicitly declared in a supported manifest or license file, with source and confidence. | `MIT` in `package.json` is a declaration. | Not a legal conclusion or proof that all shipped files use that license. Preserve unvalidated strings. |
| `license.policy.matches` | Whether a declared/recognized identifier matches a user-supplied policy under a documented identifier parser. | `MIT` is in an allowlist. | Policy is user-configured and legal review remains necessary; unknown expressions must not be treated as permitted. |
| `release.latest_version` | Latest version supplied by a named registry lookup as of a recorded query time. | Registry reports latest `2.4.1`, resolved is `2.3.0`. | Optional network lookup; distinguish absent, prerelease, yanked, and incomparable versions. No lookup is not zero lag. |

## Comparison and interpretation rules

- Compare a metric across languages only when the formula, unit, parsing coverage, and scope are equivalent; otherwise show separate values and explain why.
- Preserve raw measurements. Thresholds and labels are configurable rules, not universal truths; include threshold source and version.
- Use “unknown,” “not measured,” “unsupported,” or “partial” precisely. A metric with no applicable files is `not applicable`, not zero unless the definition explicitly defines a completed zero.
- Cite findings/evidence IDs in interpretation. A metric alone does not establish cause, intent, process compliance, individual performance, or legal risk.
- Never include source snippets, secrets, raw author email addresses, or unneeded personal data in metric evidence.
- For security, observability, standards, tenancy, and storage-fit rules, label each evidence item as direct, inferred, or unavailable; use review questions for context-dependent conclusions.

## Contribution checklist for metric additions

Before proposing a new metric, search for an existing ID; define the smallest measurable claim; specify input and support boundaries; supply synthetic examples for positive, negative/zero, and unknown/partial cases; document privacy and false-positive behavior; and add the definition to `docs/ANALYZERS.md` plus the relevant bundle manifest. A changed definition requires a new ID or an explicit schema/version migration.

## Language pack syntax profile v1

The implemented `syntax-decisions-v1` profile is shared by Python, JavaScript, TypeScript, Java, C# and PHP. It is a reproducible syntax measurement, not a full control-flow graph or universal quality grade. Parser/grammar provenance and input coverage must accompany comparisons. Source parsing uses the official [Python AST](https://docs.python.org/3/library/ast.html) or pinned [Tree-sitter bindings/grammars](https://tree-sitter.github.io/py-tree-sitter/); those parsers do not establish semantic/compiler correctness.

| Stable metric ID | Formula / unit | JSON field within each `language_analysis.files` record |
|---|---|---|
| `complexity.functions.count` | Number of parsed callable bodies, including separately measured nested functions/lambdas/methods/constructors as supported by the pack. Module/class initializer code and bodyless declarations are excluded, as are JavaScript/TypeScript test-suite container callbacks (`describe`, `context`, `suite`). | `len(functions)`; unavailable when `functions` is null. |
| `complexity.cyclomatic.syntax` | Per callable: 1 + each if/elif, loop, catch/except, conditional expression, nondefault switch/match arm, and short-circuit AND/OR operator. Each nondefault grouped arm adds one; pattern alternatives add none. Guarded wildcard arms add one; guards themselves add none. | `functions[].cyclomatic` |
| `complexity.function.physical_lines` | Inclusive callable parser span, `end_line - line + 1`; includes blanks/comments within the span. Leading decorators/attributes are grammar-dependent, as documented per pack. | Derived from `functions[].line` and `end_line`. |
| `complexity.nesting.syntax` | Maximum nested if/loop/handler/conditional/switch/match controls, baseline 0. Else-if chains stay at the initial if's level; switch arms add no level. | `functions[].nesting` |
| `security.code.candidates` | Count of selected syntax-rule occurrences; one call can match multiple rules. Rule definitions and coverage differ by language. | `len(security)`; each entry has `rule_id` and `line`; null means unavailable. |

Nested callable/class decisions do not inflate a parent. Comprehensions, match/catch guard expressions, pattern alternatives, optional chaining, null-coalescing and implicit/generated control flow are excluded. Python ellipsis stub bodies are AST callables; bodyless interfaces/signatures in other grammars are excluded. Do not use counts/spans as exact equivalents for such differing constructs. The existing Python-specific complexity metric keeps its historical semantics and IDs separately.

Example: a single function with `if (a AND b)` containing one loop containing one `if` measures cyclomatic **5** and nesting **3**, independently asserted in all six portable fixtures. Hotspots use the same review prompts across packs: cyclomatic >10, span >50, or nesting >4. Thresholds are not defect probabilities. Security totals must never be used for cross-language risk ranking, since selected rules are different.

`language_analysis.summary` records `files_analyzed/files_total` for each pack. The denominator is inventoried, in-scope source files matching that pack's extensions, including binary/malformed files as unmeasured candidates; unreadable files omitted from inventory remain separately reported by inventory. Unknown encoding/syntax/oversize/binary gives partial status and null measurements. A `recovered` file (small bounded grammar gaps) is completed and counted in `files_analyzed` and `files_recovered`, with callables containing an unparsed region excluded; Helm templates are `files_not_measured`, not malformed ([parse status](LANGUAGE_BUNDLE_SPEC.md#parse-status-and-recovered-files)); unexpected pack/dependency errors give failed status. A valid no-function/no-match file gives completed zero; an absent language gives skipped/unavailable, not a zero-risk result. No function names, source excerpts or argument values are part of this measurement contract. See the [pack specification](LANGUAGE_BUNDLE_SPEC.md) for resource/privacy limits and the contributor gate.


## Capability profiles and declarative metrics

Contract 2.0 adds [capability profiles](CAPABILITY_PROFILES.md) without changing historical callable semantics. A metric declaration is supported, unsupported or not applicable. A per-file value is completed, partial, failed, unsupported or not applicable; unavailable values are null with reasons, while completed zero is a measurement. Counts aggregate by sum; per-callable complexity/span/nesting by labeled maximum. Every metric has measured/applicable/total file counts; not-applicable files are excluded from its denominator. Source parsed coverage and all-metrics-complete coverage are separate.

| SQL ID | Static definition |
|---|---|
| `sql.statements.count` | Outer parsed statement wrappers, including supported routine declaration envelopes |
| `sql.query.joins.count` | Parsed join-clause AST nodes |
| `sql.query.subqueries.count` | Bracketed selectable query ASTs, including supported CTE forms |
| `sql.schema.tables.count` | CREATE TABLE declaration AST nodes |
| `sql.schema.constraints.count` | Defined parsed constraint/default/nullability clauses, normalized for tested dialect AST differences; not a claim of enforced constraints |
| `sql.routines.count` | Supported function/procedure declaration envelopes; body-dependent analysis remains separately partial |

SQL profile comparisons require the same declared parser/profile and explicit dialect. Thirteen dialects share an independently asserted portable case (2 statements, 1 join, 1 subquery, 1 table, 2 clauses, 0 routines). Missing dialect is unknown; HANA/Sybase are explicitly unsupported. Procedural bodies and dynamic/templated SQL do not become zero complexity or clean security. Nothing is executed against a database.

| Infrastructure ID | Static definition and applicability |
|---|---|
| `infrastructure.documents.count` | Number of accepted static documents/configuration units under the pack's parser |
| `infrastructure.resources.count` | Authored supported resource declarations; N/A for Helm/CI/Dockerfile where a cloud-resource total is not defined |
| `infrastructure.commands.count` | Supported command declarations (Docker RUN/CMD/ENTRYPOINT, recognized CI script/step fields); not execution counts; N/A elsewhere |
| `infrastructure.dependencies.count` | Supported explicit provider/module/image/chart/action references under each documented pack rule; CloudFormation dependency inference unsupported |

Provider-specific README definitions identify exact resource/dependency scope. Cross-provider totals count different authored artifact types and do not estimate deployed size, operational maturity or security. Helm templates, Jenkins/Groovy, computed values, CloudFormation intrinsics and deployment-time effects retain explicit limits. No target commands, templates, package managers, constructors or build/deployment tools execute. Every pack has the five required fixture families and meaningful negative tests; successful fixtures are a reproducibility gate, not proof of comprehensive semantic coverage.
