# Evidence-based remediation priorities, rubric 1.0

CodeSpyglass turns measured evidence into a five-level order for review and repair. The report starts with the problems that need attention, states what to do, and provides the numeric basis, example locations and all five criteria in the drilldown. The rules are reviewed heuristics. They have **not** been empirically calibrated against incidents, engineering effort, company value or financial outcomes.

| Level | Color | Meaning |
| --- | --- | --- |
| 1 | red | Must fix |
| 2 | orange | Strongly recommend fixing |
| 3 | yellow | Fix opportunistically |
| 4 | light-green | Improve for best practice |
| 5 | dark-green | Best practice |

A lower number means a higher remediation priority. Priority levels are **not averaged into a project score**: a small, well-documented project can still have an urgent dependency vulnerability. They are separate from the executive brief's area grades and overall grade at the top of `report.html` and `report.md`, which are a heuristic roll-up of these levels (each area takes its worst graded signal, raised one step when enough of its signals are healthy; see [EXECUTIVE_BRIEF.md](EXECUTIVE_BRIEF.md)). `null` means **Needs evidence** and appears in gray. Unknown, unsupported and inapplicable checks do not earn green results. Size, LOC, function totals, SQL statement/query shapes and resource totals are descriptive context rather than risk grades.

## Scope and interpretation

- A grade applies to its named metric and measured scope. A dark-green result for selected syntax rules does not certify general security. License visibility measures whether identifiers were supplied; it does not establish legal compliance or infringement.
- Security API, public-resource, secret-filename and monetary-looking type matches are contextual review candidates. Current static candidates normally receive level 3, even when the rule has high confidence that the syntax is present. Level 2 additionally needs explicit reviewed/confirmed evidence and high confidence; level 1 needs explicit validated/confirmed evidence of critical severity. Published package advisories are handled separately by their supplied severity; affected-code reachability remains unverified.
- `SourceAnalysis.source_origin=project` means no reviewed generated/vendor path rule matched; it does not verify authorship. Function and source-pattern priorities exclude generated, vendor and unknown-origin records. Raw metrics remain available. All inventoried dependency advisory matches remain relevant regardless of source origin: a generated bundle can still ship a vulnerable dependency. Lockfiles in vendored (conventional third-party folders or `--vendored`) and generated folders are in advisory scope; their matches count toward totals and `dependencies.known_advisories` at their supplied severity and are labelled with the lockfile's origin. Manifests and lockfiles inside a test-fixture or archived folder (a path component named `fixtures`, `fixture`, `__fixtures__`, `testdata`, `test-data`, `test_data`, `archived` or `archive`, case-insensitive; a folder-name heuristic, so `fixtures-lib/`, `src/archive_utils/` and `archive.py` stay production) get `origin: "fixture"` or `"archived"`: their advisories are listed after the rest and labelled "Test fixture" or "Archived" (not graded), but do not count toward `dependencies.known_advisories` or the default remediation plan, because they are not the project's live dependencies. Use `--exclude` to drop them entirely.
- Partial checks retain observed problems. For example, a critical advisory remains red if other lookups failed. Missing checks prevent a clean result and prevent light/dark-green callable ratings; they are not assigned a fabricated zero. Absent source security measurements and a completed legacy analyzer with zero applicable files remain ungraded.
- Function thresholds use the common `syntax-decisions-v1` profile across supported programming languages. The decision score counts selected syntax decisions, not every control-flow path. Function length is the inclusive span of physical lines, including blank/comment lines in that span. Nesting counts selected control-flow constructs. These are review triggers, not universal limits on correct code. SQL/infrastructure callable metrics are excluded when their capability profile marks them inapplicable.
- Advisory counts deduplicate aliases (for example CVE and GHSA identifiers) and repeated lockfile paths for the same package version. Different affected package versions remain separate work. Severity is case-insensitive; `MODERATE` means medium; an advisory with no severity, even after its alias records are checked, is counted as unrated (never as medium) and holds level 2, because it could be critical. When records of one vulnerability disagree, the highest rating counts, and any rating replaces a missing one. Example fixed versions are supplied advisory values, not a claim that any listed release is suitable for every application.
- License visibility deduplicates package versions and normalizes NuGet name case and PyPI names. A PyPI exact pin is compared in PEP 440 normal form (`==1.1` and `1.1.0` agree; a trailing `\` line continuation is ignored), and a Go `v` prefix is dropped. Ranges, wildcards (`==1.0.*`), `===` and other specifiers keep their text, so they never take an exact release's license. A RubyGems platform gem (`1.2.3-x86_64-linux`) takes the license the lookup returned for its exact base version `1.2.3`; nothing else is borrowed. Non-registry packages (workspace `link:`/`workspace:`, local paths, VCS and URL sources) are left out of the denominator and counted separately, because a registry license lookup does not apply to them. Empty/unknown/NOASSERTION metadata remains a gap. Missing registry metadata calls for confirming evidence, not a legal conclusion. Project-declared licenses remain separate raw evidence and do not replace resolved transitive package-license records.
- Supplied line-coverage artifacts are never added together as though they covered the whole project. The lowest readable artifact determines the priority; an unreadable supported artifact prevents a green result. Freshness, representativeness and whole-project scope still need confirmation. Test filenames alone can receive at most level 3; they do not prove tests pass or code is covered. CodeSpyglass does not execute the target tests.
- CI file presence cannot earn level 5. Parsed configuration can earn level 4, but required-check enforcement and a successful test run need separate verified evidence. Documentation grades measure discoverable entry points only; filenames do not establish accurate instructions.
- Data-type and accessibility checks currently produce candidates without domain/rendered verification. Their absence stays gray. High confidence in a narrow measurement is not confidence that the whole product is safe.

## Improvement targets

Each graded metric includes the criterion for the next level, and each ungraded metric explains the missing check to complete. These targets are conditional: make the change, repeat the relevant measurement and confirm its scope before claiming improvement. Reaching a threshold does not predict business value or promise an effort saving. For level 5 the target is to maintain the measured practice.

## Criteria by metric

The engine selects the highest applicable concern (the lowest number), subject to the evidence and completeness rules above. Some criteria reserve a level for stronger evidence that current static analyzers do not collect; the engine does not invent that evidence. In particular, documentation filename checks cannot emit level 1, and current data/accessibility candidates cannot establish level 5.

### `dependencies.known_advisories`

| Level | Criterion |
| --- | --- |
| 1 | At least one published critical-severity advisory matches an inventoried package version. |
| 2 | No critical match; at least one published high-severity or unrated advisory matches. |
| 3 | No critical/high or unrated match; a medium/moderate-severity advisory matches. |
| 4 | Only low-severity advisory matches remain. |
| 5 | The advisory lookup completed and returned no matches for the inventoried scope. |

A match whose advisory names no fixed release counts one level less severe than its severity, but never below level 4. Malicious packages, matches with no severity and matches whose fix could not be identified keep their full weight. The summary states how many matches this applied to.

### `maintainability.branching`

| Level | Criterion |
| --- | --- |
| 1 | The highest measured project-function decision score is at least 50. |
| 2 | The highest measured decision score is 21–49. |
| 3 | The highest measured decision score is 11–20. |
| 4 | All measured decision scores are 10 or lower, with at least one 6–10. |
| 5 | Every measured decision score is 5 or lower and applicable parsing is complete. |

### `maintainability.function_length`

| Level | Criterion |
| --- | --- |
| 1 | At least one project function spans more than 1,000 physical lines. |
| 2 | The longest project function spans 251–1,000 physical lines. |
| 3 | The longest project function spans 101–250 physical lines. |
| 4 | The longest project function spans 51–100 physical lines. |
| 5 | Every measured project function spans 50 lines or fewer and parsing is complete. |

### `maintainability.nesting`

| Level | Criterion |
| --- | --- |
| 1 | Project-function control flow reaches at least 10 nested levels. |
| 2 | The deepest measured control flow has 7–9 levels. |
| 3 | The deepest measured control flow has 5–6 levels. |
| 4 | The deepest measured control flow has 4 levels. |
| 5 | Every measured project function has at most 3 levels and parsing is complete. |

### `security.source_patterns`

| Level | Criterion |
| --- | --- |
| 1 | A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level. |
| 2 | A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy. |
| 3 | Selected medium/unknown-severity API or syntax candidates need contextual review. |
| 4 | Only low-severity source review candidates remain. |
| 5 | All applicable selected source checks completed with no candidates; this is not comprehensive security clearance. |

### `dependencies.license_visibility`

| Level | Criterion |
| --- | --- |
| 1 | Returned records identify licenses for fewer than 25% of inventoried package versions. |
| 2 | Returned records identify licenses for 25% to less than 75% of versions. |
| 3 | At least 75%, but fewer than 100%, of versions have usable license identifiers. |
| 4 | All inventoried versions have identifiers, but lookup freshness/completion still needs confirmation. |
| 5 | The inventory and license lookup completed with usable identifiers for every inventoried version. |

### `testing.coverage_evidence`

| Level | Criterion |
| --- | --- |
| 1 | The lowest valid supplied line-coverage artifact reports less than 20%. |
| 2 | The lowest artifact reports 20% to less than 50%, or conventional tests and usable coverage evidence are both absent. |
| 3 | The lowest artifact reports 50% to less than 80%, or tests are visible but usable coverage evidence is missing. |
| 4 | Every supplied valid artifact reports at least 80%, with a lowest value below 90%. |
| 5 | Every supplied valid artifact reports at least 90% and all discovered supported artifacts were readable; scope/freshness still need confirmation. |

### `delivery.ci_evidence`

| Level | Criterion |
| --- | --- |
| 1 | A critical workflow issue has explicit validated/confirmed evidence; missing configuration alone cannot trigger this level. |
| 2 | A high-confidence high-severity workflow issue is reported, or no conventional CI configuration is found in the checked scope. |
| 3 | A selected workflow permission candidate remains, or configuration is present but cannot be fully checked. |
| 4 | Recognized CI configuration parses with no selected permission candidates; required checks and successful execution are still unverified. |
| 5 | Evidence verifies both required CI checks and successful test execution, beyond configuration-file presence. |

### `documentation.entry_points`

| Level | Criterion |
| --- | --- |
| 1 | A blocking documentation failure is independently confirmed; filename absence alone cannot trigger this level. |
| 2 | Neither a README nor conventional project documentation is found in the checked scope. |
| 3 | Only a README or an unstructured documentation set is discoverable. |
| 4 | A README and additional project documentation are discoverable, but one or more architecture/development/operations entry points are missing. |
| 5 | README, architecture, development/contribution and operations/runbook entry points are all discoverable; content quality remains a separate review. |

### `security.secret_files`

| Level | Criterion |
| --- | --- |
| 1 | A critical credential-exposure finding has explicit validated/confirmed evidence; filenames alone cannot trigger this level. |
| 2 | A high-confidence high-severity credential-exposure finding is reported. |
| 3 | One or more filenames suggest local secrets/configuration and need contents/tracking review. |
| 4 | Only low-severity secret-handling review candidates remain. |
| 5 | The checked scope contains no selected secret-like filenames; a content secret scan is still a separate control. |

### `security.exposed_secrets`

| Level | Criterion |
| --- | --- |
| 1 | A live-looking private key or cloud credential matches a confirmed key format in the working tree or scanned Git history; a match is not proof the credential is valid. |
| 2 | A live-looking credential matches another confirmed token or key format. |
| 3 | Only passwords in connection addresses or medium-severity confirmed formats, such as a JSON Web Token or an encrypted private key, remain outside test, example, placeholder and development-default use. |
| 4 | No confirmed credential was found: only random-looking values to check, development defaults or test, example or placeholder candidates remain, or the working tree is clean but Git history was not fully scanned. |
| 5 | The working tree and all reachable Git history were scanned with no candidate beyond values merely named like a secret; the named rules do not detect every credential format. |

**Evidence rule.** Only a confirmed pattern can reach levels 1 to 3. A random-looking value is a guess to check, so it never ranks among the biggest risks on its own. A row is live-looking only when the value itself shows evidence: a documented provider format, a private key block, a password in a connection address whose host is not local or a default, or a random-looking value under a secret-like name. A value found by its name alone is "named like a secret, to check": listed and counted apart, and never graded.

**Action rule.** Levels 1 and 2 give "Rotate exposed credentials and purge them from Git history". Anything less gives "Check the possible secrets and move any real one to a secret store", with no advice to rewrite history unless a confirmed credential pattern proves valid. That action is listed at level 4 too, because someone still has to check the values.

**Origin rule.** Every origin is scanned and every row carries an `origin` label (`team`, `vendored`, `generated` or `unknown`). Origin never changes a secret's level: a live-looking confirmed private key or cloud credential is level 1 (Must fix) in team, vendored, generated or unknown-origin code alike, because a committed credential is exposed wherever it sits. Rows in vendored code also get the hint to update or replace the upstream copy (or report it upstream); rows in generated code, to fix the generator or its source and regenerate. A confirmed pattern found only in vendored code is also labelled "probably upstream example material"; the label does not change the level.

This is the one deliberate exception to "syntax presence alone cannot reach level 1": a committed private key or cloud credential in a documented format is treated as exposed until someone privately confirms otherwise, because rotation is cheap and a missed live key is not. Rows from test, example or placeholder use never reach levels 1–3. An incomplete working-tree scan with no candidate stays ungraded; history that was not fully scanned (limit reached, shallow or partial clone, disabled, not a repository) caps a clean result at level 4.

### `security.cryptography`

| Level | Criterion |
| --- | --- |
| 1 | A weak cryptographic use is confirmed to protect production data or connections; a pattern match alone cannot trigger this level. |
| 2 | In team or unknown-origin code outside tests and examples, TLS or certificate verification is disabled, a protocol older than TLS 1.2 is configured, an RSA or DH key is below 2048 bits, or a key, IV or salt is hard-coded. |
| 3 | In team or unknown-origin code outside tests and examples, other weak or deprecated cryptography is used: MD5, SHA-1, DES/3DES, RC4, ECB mode, small curves, DSA or a non-cryptographic random source near key material. |
| 4 | Only quantum-vulnerable public-key use (RSA, ECDSA, ECDH, EdDSA, DH) that needs a migration plan, or weak use confined to tests, examples, vendored or generated code, remains. |
| 5 | Applicable source and configuration files were checked with no weak or quantum-vulnerable use found; this covers the catalogue's named rules only. |

**Origin rule.** Every origin is scanned, counted in the totals and shown by default. Weak or deprecated use in team code, and in `unknown`-origin code (never assumed to be someone else's), keeps levels 2 and 3. The same use in `vendored` or `generated` code is rated at most level 4, with the action to update or replace the upstream copy, or to fix the generator or its source and regenerate, instead of editing the copied or generated file. Team-code grading is unchanged.

Quantum-vulnerable use is a migration-planning item, not a weakness today, so it never rates below level 4. MD5/SHA-1 and Requests/urllib3 TLS-verification matches already reported by the language security packs stay under `security.source_patterns` and are referenced, not counted again. No applicable source or configuration file leaves the metric ungraded. Both metrics were added to rubric 1.0 without changing any existing criterion.

### `infrastructure.configuration`

| Level | Criterion |
| --- | --- |
| 1 | A critical infrastructure issue has explicit validated/confirmed evidence; a public literal alone is not enough. |
| 2 | A selected high-severity, high-confidence infrastructure setting needs prompt review. |
| 3 | Selected configuration candidates need deployment-context review. |
| 4 | Only low-severity infrastructure candidates remain. |
| 5 | Every applicable selected static infrastructure check completed without candidates; deployed state is outside this rating. |

### `data.type_review`

| Level | Criterion |
| --- | --- |
| 1 | A critical data-loss/precision issue has explicit validated/confirmed evidence. |
| 2 | A high-confidence high-severity data-type issue is reported. |
| 3 | Selected monetary-looking floating-point or other defined type candidates need domain review. |
| 4 | The flagged fields have low-severity residual review work after domain validation. |
| 5 | All applicable fields were explicitly checked and domain-validated without unresolved candidates; current naming clues alone do not establish this. |

### `frontend.accessibility`

| Level | Criterion |
| --- | --- |
| 1 | A critical rendered accessibility barrier has explicit validated/confirmed evidence. |
| 2 | A serious rendered barrier is confirmed and requires prompt remediation. |
| 3 | Static source candidates need rendered-page and assistive-technology review. |
| 4 | Automated barriers have been resolved and a documented manual review remains. |
| 5 | Applicable automated and manual checks are verified with no unresolved barriers; static source absence alone does not establish this. |

### `analysis.source_coverage`

| Level | Criterion |
| --- | --- |
| 1 | Fewer than 25% of selected project-source files completed their supported checks. |
| 2 | At least 25%, but fewer than 75%, completed their supported checks. |
| 3 | At least 75%, but fewer than 95%, completed their supported checks. |
| 4 | At least 95%, but fewer than 100%, completed their supported checks. |
| 5 | Every selected project-source file completed its supported checks; this measures analysis coverage, not product quality. |

## Serialized contract and contributor checks

`src/codespyglass/priorities.py` is the authoritative rule implementation. Every product/analysis metric has a stable `metric_id`, a `rubric_version` of `1.0`, and all five `PriorityCriterion(level, criterion)` records. The public builder returns `PriorityAssessment` records with:

- `metric_id`, `title`, `level` (`1`–`5` or `null`), `summary` and `action`;
- `next_target`, `target_level` (`1`–`5` or `null`), `evidence_refs`, `coverage` and `confidence` (`high`, `medium`, `low`, `unknown`);
- `criteria`, `kind` (`product`, `analysis`, `context`) and `rubric_version`;
- up to ten `examples`, each containing `path`, `line`, `detail` and `ref` (nullable except `detail`). Example details contain bounded numeric/rule/package evidence, not source excerpts, credential values or function identifiers. Engine-produced paths are relative or null.

`kind=analysis` marks check completeness rather than product risk. `kind=context` is always ungraded and has no five-level criteria. Unknown product and analysis metrics retain their criteria so readers can see what would make the metric assessable. Evidence references use `finding:`, `analyzer:` or `advisory:` anchors. The report-level `priority_assessment_contract_version` is `1.0`; the older `metric_assessments` contract remains available for compatibility.

The machine-readable record schema is [`priority-assessment-v1.schema.json`](../schemas/priority-assessment-v1.schema.json). Before submitting a rubric or language-pack change, run:

```sh
.venv/bin/python -m pytest -q tests/unit/test_priorities.py tests/unit/test_priority_reports.py tests/unit/test_priority_dashboard.py
.venv/bin/ruff check src/codespyglass/priorities.py tests/unit/test_priorities.py
.venv/bin/mypy src/codespyglass/priorities.py
```

New measurements must declare capability/applicability and preserve partial/unavailable states. Add meaningful threshold-boundary, missing-input and generated/vendor-scope tests. New risk metrics need all five explicit criteria and a documented rule-version change; raw counts must not be given risk grades without a defensible interpretation. Changes that alter a criterion or threshold require a rubric version change and a compatible schema/report update.
