# Grading criteria

Generated file. Do not edit by hand; a test fails if it differs from the code. Regenerate with:

```shell
uv run python -m codespyglass.insights.grading_doc > docs/GRADING_CRITERIA.md
```

Every metric is graded on a five-point level, 1 (worst) to 5 (best), shown as a letter (A = 5, B = 4, C = 3, D = 2, F = 1). The scale skips E: there is no E grade.

| Grade | Level | Meaning |
|---|---|---|
| A | 5 | Healthy |
| B | 4 | Good, with minor gaps |
| C | 3 | Workable; needs targeted fixes |
| D | 2 | Significant risks to address |
| F | 1 | Critical issues come first |

The criteria are review prompts with stated limits, not industry benchmarks or proof of quality. A syntax match is a candidate for review, not a confirmed defect. Missing or partial evidence never earns a green grade: the metric is left ungraded or capped.

Sections: [metrics graded the same way for every language](#metrics-graded-the-same-way-for-every-language), [by language](#by-language), [derived signals](#derived-signals-in-the-executive-brief) and [how grades roll up](#how-grades-roll-up).

## Metrics graded the same way for every language

These grade repository-level evidence (dependencies, tests, CI, documentation, secrets, data types, accessibility and analysis coverage). The criteria do not depend on the language.

### Known dependency vulnerabilities (`dependencies.known_advisories`)

| Grade | Criterion |
|---|---|
| A | The advisory lookup completed and returned no matches for the inventoried scope. |
| B | Only low-severity advisory matches remain. |
| C | No critical/high or unrated match; a medium/moderate-severity advisory matches. |
| D | No critical match; at least one published high-severity or unrated advisory matches. |
| F | At least one published critical-severity advisory matches an inventoried package version. |

A match whose advisory names no fixed release counts one level less severe than its severity (a critical one as high, down to low), so fixable matches left unfixed weigh more. Malicious packages, matches with no severity and matches whose fix could not be identified keep their full weight.

### Package license visibility (`dependencies.license_visibility`)

| Grade | Criterion |
|---|---|
| A | The inventory and license lookup completed with usable identifiers for every inventoried version. |
| B | All inventoried versions have identifiers, but lookup freshness/completion still needs confirmation. |
| C | At least 75%, but fewer than 100%, of versions have usable license identifiers. |
| D | Returned records identify licenses for 25% to less than 75% of versions. |
| F | Returned records identify licenses for fewer than 25% of inventoried package versions. |

### Test coverage evidence (`testing.coverage_evidence`)

| Grade | Criterion |
|---|---|
| A | Every supplied valid artifact reports at least 90% and all discovered supported artifacts were readable; scope/freshness still need confirmation. |
| B | Every supplied valid artifact reports at least 80%, with a lowest value below 90%. |
| C | The lowest artifact reports 50% to less than 80%, or tests are visible but usable coverage evidence is missing. |
| D | The lowest artifact reports 20% to less than 50%, or conventional tests and usable coverage evidence are both absent. |
| F | The lowest valid supplied line-coverage artifact reports less than 20%. |

### Build and test automation (`delivery.ci_evidence`)

| Grade | Criterion |
|---|---|
| A | Evidence verifies both required CI checks and successful test execution, beyond configuration-file presence. |
| B | Recognized CI configuration parses with no selected permission candidates; required checks and successful execution are still unverified. |
| C | A selected workflow permission candidate remains, or configuration is present but cannot be fully checked. |
| D | A high-confidence high-severity workflow issue is reported, or no conventional CI configuration is found in the checked scope. |
| F | A critical workflow issue has explicit validated/confirmed evidence; missing configuration alone cannot trigger this level. |

### Documentation entry points (`documentation.entry_points`)

| Grade | Criterion |
|---|---|
| A | README, architecture, development/contribution and operations/runbook entry points are all discoverable; content quality remains a separate review. |
| B | A README and additional project documentation are discoverable, but one or more architecture/development/operations entry points are missing. |
| C | Only a README or an unstructured documentation set is discoverable. |
| D | Neither a README nor conventional project documentation is found in the checked scope. |
| F | A blocking documentation failure is independently confirmed; filename absence alone cannot trigger this level. |

### Secret-like files (`security.secret_files`)

| Grade | Criterion |
|---|---|
| A | The checked scope contains no selected secret-like filenames; a content secret scan is still a separate control. |
| B | Only low-severity secret-handling review candidates remain. |
| C | One or more filenames suggest local secrets/configuration and need contents/tracking review. |
| D | A high-confidence high-severity credential-exposure finding is reported. |
| F | A critical credential-exposure finding has explicit validated/confirmed evidence; filenames alone cannot trigger this level. |

### Secrets in code and history (`security.exposed_secrets`)

| Grade | Criterion |
|---|---|
| A | The working tree and all reachable Git history were scanned with no candidate beyond values merely named like a secret; the named rules do not detect every credential format. |
| B | No confirmed credential was found: only random-looking values to check, development defaults or test, example or placeholder candidates remain, or the working tree is clean but Git history was not fully scanned. |
| C | Only passwords in connection addresses or medium-severity confirmed formats, such as a JSON Web Token or an encrypted private key, remain outside test, example, placeholder and development-default use. |
| D | A live-looking credential matches another confirmed token or key format. |
| F | A live-looking private key or cloud credential matches a confirmed key format in the working tree or scanned Git history; a match is not proof the credential is valid. |

### Cryptography at risk (`security.cryptography`)

| Grade | Criterion |
|---|---|
| A | Applicable source and configuration files were checked with no weak or quantum-vulnerable use found; this covers the catalogue's named rules only. |
| B | Only quantum-vulnerable public-key use (RSA, ECDSA, ECDH, EdDSA, DH) that needs a migration plan, or weak use confined to tests, examples, vendored or generated code, remains. |
| C | In team or unknown-origin code outside tests and examples, other weak or deprecated cryptography is used: MD5, SHA-1, DES/3DES, RC4, ECB mode, small curves, DSA or a non-cryptographic random source near key material. |
| D | In team or unknown-origin code outside tests and examples, TLS or certificate verification is disabled, a protocol older than TLS 1.2 is configured, an RSA or DH key is below 2048 bits, or a key, IV or salt is hard-coded. |
| F | A weak cryptographic use is confirmed to protect production data or connections; a pattern match alone cannot trigger this level. |

### Data types to review (`data.type_review`)

| Grade | Criterion |
|---|---|
| A | All applicable fields were explicitly checked and domain-validated without unresolved candidates; current naming clues alone do not establish this. |
| B | The flagged fields have low-severity residual review work after domain validation. |
| C | Selected monetary-looking floating-point or other defined type candidates need domain review. |
| D | A high-confidence high-severity data-type issue is reported. |
| F | A critical data-loss/precision issue has explicit validated/confirmed evidence. |

### Accessibility barriers to review (`frontend.accessibility`)

| Grade | Criterion |
|---|---|
| A | Applicable automated and manual checks are verified with no unresolved barriers; static source absence alone does not establish this. |
| B | Automated barriers have been resolved and a documented manual review remains. |
| C | Static source candidates need rendered-page and assistive-technology review. |
| D | A serious rendered barrier is confirmed and requires prompt remediation. |
| F | A critical rendered accessibility barrier has explicit validated/confirmed evidence. |

### Checks still to complete (`analysis.source_coverage`)

| Grade | Criterion |
|---|---|
| A | Every selected project-source file completed its supported checks; this measures analysis coverage, not product quality. |
| B | At least 95%, but fewer than 100%, completed their supported checks. |
| C | At least 75%, but fewer than 95%, completed their supported checks. |
| D | At least 25%, but fewer than 75%, completed their supported checks. |
| F | Fewer than 25% of selected project-source files completed their supported checks. |

## By language

Four metrics depend on the language: complicated functions, long functions and deeply nested logic (from function measurements), and the review rules that feed risky source patterns (or infrastructure settings for declarative configuration). The numbers in each table come from the same rubric for every language that supports the metric. Every other metric above applies to every language.

### Metric profiles

| Profile | Counts | What it measures |
|---|---|---|
| `infrastructure-static-v1` | `complexity.functions.count`, `complexity.cyclomatic.syntax`, `complexity.function.physical_lines`, `complexity.nesting.syntax`, `security.code.candidates`, `infrastructure.documents.count`, `infrastructure.resources.count`, `infrastructure.commands.count`, `infrastructure.dependencies.count` | Counts documents, resources, commands and dependencies in declarative configuration. It does not measure callable complexity, length or nesting. |
| `sql-static-v1` | `complexity.functions.count`, `complexity.cyclomatic.syntax`, `complexity.function.physical_lines`, `complexity.nesting.syntax`, `security.code.candidates`, `sql.statements.count`, `sql.query.joins.count`, `sql.query.subqueries.count`, `sql.schema.tables.count`, `sql.schema.constraints.count`, `sql.routines.count` | Counts statements, joins, subqueries, tables, constraints and routines. It does not measure callable complexity, length or nesting. |
| `syntax-decisions-v1` | `complexity.functions.count`, `complexity.cyclomatic.syntax`, `complexity.function.physical_lines`, `complexity.nesting.syntax`, `security.code.candidates` | Each callable starts at a decision score of 1 and adds 1 for each supported branch, loop, handler, conditional or short-circuit construct. Length is the inclusive physical span of the callable, and nesting is the deepest level of control flow. Nested callables do not inflate their parents. This is a syntax count, not a control-flow graph. |

### Bash / POSIX shell (`bash`)

- Detected by: file extension. Extensions: `.sh`, `.bash`.
- Parser: Tree-sitter Bash / POSIX shell. Metric profile: `syntax-decisions-v1`.
- Details and limits: `src/codespyglass/languages/bash/README.md`.
- Not measured for this language: `security.taint_flow`, `complexity.control_flow_graph`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Function metrics are graded from the highest value found in project source (generated, vendored and unknown-origin files are excluded, and so are test files, whose functions stay in the function evidence but do not grade production code health). A or B needs complete parsing of every applicable file.

| Grade | Complicated functions (`maintainability.branching`) | Long functions (`maintainability.function_length`) | Deeply nested logic (`maintainability.nesting`) |
|---|---|---|---|
| A | Every measured decision score is 5 or lower and applicable parsing is complete. | Every measured project function spans 50 lines or fewer and parsing is complete. | Every measured project function has at most 3 levels and parsing is complete. |
| B | All measured decision scores are 10 or lower, with at least one 6–10. | The longest project function spans 51–100 physical lines. | The deepest measured control flow has 4 levels. |
| C | The highest measured decision score is 11–20. | The longest project function spans 101–250 physical lines. | The deepest measured control flow has 5–6 levels. |
| D | The highest measured decision score is 21–49. | The longest project function spans 251–1,000 physical lines. | The deepest measured control flow has 7–9 levels. |
| F | The highest measured project-function decision score is at least 50. | At least one project function spans more than 1,000 physical lines. | Project-function control flow reaches at least 10 nested levels. |

#### Risky source patterns (`security.source_patterns`)

| Grade | Criterion |
|---|---|
| A | All applicable selected source checks completed with no candidates; this is not comprehensive security clearance. |
| B | Only low-severity source review candidates remain. |
| C | Selected medium/unknown-severity API or syntax candidates need contextual review. |
| D | A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy. |
| F | A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-BASH-EVAL-001` | Shell eval command candidate | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### C (`c`)

- Detected by: file extension. Extensions: `.c`.
- Parser: Tree-sitter C. Metric profile: `syntax-decisions-v1`.
- Details and limits: `src/codespyglass/languages/c/README.md`.
- Not measured for this language: `security.taint_flow`, `complexity.control_flow_graph`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Function metrics are graded from the highest value found in project source (generated, vendored and unknown-origin files are excluded, and so are test files, whose functions stay in the function evidence but do not grade production code health). A or B needs complete parsing of every applicable file.

| Grade | Complicated functions (`maintainability.branching`) | Long functions (`maintainability.function_length`) | Deeply nested logic (`maintainability.nesting`) |
|---|---|---|---|
| A | Every measured decision score is 5 or lower and applicable parsing is complete. | Every measured project function spans 50 lines or fewer and parsing is complete. | Every measured project function has at most 3 levels and parsing is complete. |
| B | All measured decision scores are 10 or lower, with at least one 6–10. | The longest project function spans 51–100 physical lines. | The deepest measured control flow has 4 levels. |
| C | The highest measured decision score is 11–20. | The longest project function spans 101–250 physical lines. | The deepest measured control flow has 5–6 levels. |
| D | The highest measured decision score is 21–49. | The longest project function spans 251–1,000 physical lines. | The deepest measured control flow has 7–9 levels. |
| F | The highest measured project-function decision score is at least 50. | At least one project function spans more than 1,000 physical lines. | Project-function control flow reaches at least 10 nested levels. |

#### Risky source patterns (`security.source_patterns`)

| Grade | Criterion |
|---|---|
| A | All applicable selected source checks completed with no candidates; this is not comprehensive security clearance. |
| B | Only low-severity source review candidates remain. |
| C | Selected medium/unknown-severity API or syntax candidates need contextual review. |
| D | A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy. |
| F | A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-C-GETS-001` | C unbounded gets input API candidate | medium | medium |
| `SEC-C-STRCPY-001` | C unbounded string-copy API candidate | medium | medium |
| `SEC-C-SYSTEM-001` | C command-processor API candidate | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### C# (`csharp`)

- Detected by: file extension. Extensions: `.cs`.
- Parser: Tree-sitter C#. Metric profile: `syntax-decisions-v1`.
- Details and limits: `src/codespyglass/languages/csharp/README.md`.
- Not measured for this language: `security.taint_flow`, `complexity.control_flow_graph`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Function metrics are graded from the highest value found in project source (generated, vendored and unknown-origin files are excluded, and so are test files, whose functions stay in the function evidence but do not grade production code health). A or B needs complete parsing of every applicable file.

| Grade | Complicated functions (`maintainability.branching`) | Long functions (`maintainability.function_length`) | Deeply nested logic (`maintainability.nesting`) |
|---|---|---|---|
| A | Every measured decision score is 5 or lower and applicable parsing is complete. | Every measured project function spans 50 lines or fewer and parsing is complete. | Every measured project function has at most 3 levels and parsing is complete. |
| B | All measured decision scores are 10 or lower, with at least one 6–10. | The longest project function spans 51–100 physical lines. | The deepest measured control flow has 4 levels. |
| C | The highest measured decision score is 11–20. | The longest project function spans 101–250 physical lines. | The deepest measured control flow has 5–6 levels. |
| D | The highest measured decision score is 21–49. | The longest project function spans 251–1,000 physical lines. | The deepest measured control flow has 7–9 levels. |
| F | The highest measured project-function decision score is at least 50. | At least one project function spans more than 1,000 physical lines. | Project-function control flow reaches at least 10 nested levels. |

#### Risky source patterns (`security.source_patterns`)

| Grade | Criterion |
|---|---|
| A | All applicable selected source checks completed with no candidates; this is not comprehensive security clearance. |
| B | Only low-severity source review candidates remain. |
| C | Selected medium/unknown-severity API or syntax candidates need contextual review. |
| D | A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy. |
| F | A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-CSHARP-HASH-WEAK-001` | C# weak digest API candidate detected | medium | medium |
| `SEC-CSHARP-BINARYFORMATTER-001` | C# BinaryFormatter construction candidate detected | medium | medium |
| `SEC-CSHARP-PROCESS-START-001` | C# process execution API candidate detected | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### C++ (`cpp`)

- Detected by: file extension. Extensions: `.cc`, `.cpp`, `.cxx`, `.hpp`, `.hh`, `.hxx`.
- Parser: Tree-sitter C++. Metric profile: `syntax-decisions-v1`.
- Details and limits: `src/codespyglass/languages/cpp/README.md`.
- Not measured for this language: `security.taint_flow`, `complexity.control_flow_graph`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Function metrics are graded from the highest value found in project source (generated, vendored and unknown-origin files are excluded, and so are test files, whose functions stay in the function evidence but do not grade production code health). A or B needs complete parsing of every applicable file.

| Grade | Complicated functions (`maintainability.branching`) | Long functions (`maintainability.function_length`) | Deeply nested logic (`maintainability.nesting`) |
|---|---|---|---|
| A | Every measured decision score is 5 or lower and applicable parsing is complete. | Every measured project function spans 50 lines or fewer and parsing is complete. | Every measured project function has at most 3 levels and parsing is complete. |
| B | All measured decision scores are 10 or lower, with at least one 6–10. | The longest project function spans 51–100 physical lines. | The deepest measured control flow has 4 levels. |
| C | The highest measured decision score is 11–20. | The longest project function spans 101–250 physical lines. | The deepest measured control flow has 5–6 levels. |
| D | The highest measured decision score is 21–49. | The longest project function spans 251–1,000 physical lines. | The deepest measured control flow has 7–9 levels. |
| F | The highest measured project-function decision score is at least 50. | At least one project function spans more than 1,000 physical lines. | Project-function control flow reaches at least 10 nested levels. |

#### Risky source patterns (`security.source_patterns`)

| Grade | Criterion |
|---|---|
| A | All applicable selected source checks completed with no candidates; this is not comprehensive security clearance. |
| B | Only low-severity source review candidates remain. |
| C | Selected medium/unknown-severity API or syntax candidates need contextual review. |
| D | A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy. |
| F | A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-CPP-GETS-001` | C++ unbounded gets input API candidate | medium | medium |
| `SEC-CPP-STRCPY-001` | C++ unbounded string-copy API candidate | medium | medium |
| `SEC-CPP-SYSTEM-001` | C++ command-processor API candidate | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### Go (`go`)

- Detected by: file extension. Extensions: `.go`.
- Parser: Tree-sitter Go. Metric profile: `syntax-decisions-v1`.
- Details and limits: `src/codespyglass/languages/go/README.md`.
- Not measured for this language: `security.taint_flow`, `complexity.control_flow_graph`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Function metrics are graded from the highest value found in project source (generated, vendored and unknown-origin files are excluded, and so are test files, whose functions stay in the function evidence but do not grade production code health). A or B needs complete parsing of every applicable file.

| Grade | Complicated functions (`maintainability.branching`) | Long functions (`maintainability.function_length`) | Deeply nested logic (`maintainability.nesting`) |
|---|---|---|---|
| A | Every measured decision score is 5 or lower and applicable parsing is complete. | Every measured project function spans 50 lines or fewer and parsing is complete. | Every measured project function has at most 3 levels and parsing is complete. |
| B | All measured decision scores are 10 or lower, with at least one 6–10. | The longest project function spans 51–100 physical lines. | The deepest measured control flow has 4 levels. |
| C | The highest measured decision score is 11–20. | The longest project function spans 101–250 physical lines. | The deepest measured control flow has 5–6 levels. |
| D | The highest measured decision score is 21–49. | The longest project function spans 251–1,000 physical lines. | The deepest measured control flow has 7–9 levels. |
| F | The highest measured project-function decision score is at least 50. | At least one project function spans more than 1,000 physical lines. | Project-function control flow reaches at least 10 nested levels. |

#### Risky source patterns (`security.source_patterns`)

| Grade | Criterion |
|---|---|
| A | All applicable selected source checks completed with no candidates; this is not comprehensive security clearance. |
| B | Only low-severity source review candidates remain. |
| C | Selected medium/unknown-severity API or syntax candidates need contextual review. |
| D | A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy. |
| F | A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-GO-HASH-WEAK-001` | Go MD5/SHA-1 digest API candidate | medium | medium |
| `SEC-GO-SHELL-001` | Go explicit command-shell invocation candidate | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### Java (`java`)

- Detected by: file extension. Extensions: `.java`.
- Parser: Tree-sitter Java. Metric profile: `syntax-decisions-v1`.
- Details and limits: `src/codespyglass/languages/java/README.md`.
- Not measured for this language: `security.taint_flow`, `complexity.control_flow_graph`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Function metrics are graded from the highest value found in project source (generated, vendored and unknown-origin files are excluded, and so are test files, whose functions stay in the function evidence but do not grade production code health). A or B needs complete parsing of every applicable file.

| Grade | Complicated functions (`maintainability.branching`) | Long functions (`maintainability.function_length`) | Deeply nested logic (`maintainability.nesting`) |
|---|---|---|---|
| A | Every measured decision score is 5 or lower and applicable parsing is complete. | Every measured project function spans 50 lines or fewer and parsing is complete. | Every measured project function has at most 3 levels and parsing is complete. |
| B | All measured decision scores are 10 or lower, with at least one 6–10. | The longest project function spans 51–100 physical lines. | The deepest measured control flow has 4 levels. |
| C | The highest measured decision score is 11–20. | The longest project function spans 101–250 physical lines. | The deepest measured control flow has 5–6 levels. |
| D | The highest measured decision score is 21–49. | The longest project function spans 251–1,000 physical lines. | The deepest measured control flow has 7–9 levels. |
| F | The highest measured project-function decision score is at least 50. | At least one project function spans more than 1,000 physical lines. | Project-function control flow reaches at least 10 nested levels. |

#### Risky source patterns (`security.source_patterns`)

| Grade | Criterion |
|---|---|
| A | All applicable selected source checks completed with no candidates; this is not comprehensive security clearance. |
| B | Only low-severity source review candidates remain. |
| C | Selected medium/unknown-severity API or syntax candidates need contextual review. |
| D | A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy. |
| F | A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-JAVA-HASH-WEAK-001` | Java weak digest API candidate detected | medium | medium |
| `SEC-JAVA-RUNTIME-EXEC-001` | Java Runtime process execution API candidate detected | medium | medium |
| `SEC-JAVA-OBJECTINPUTSTREAM-001` | Java object deserialization stream construction candidate detected | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### JavaScript (`javascript`)

- Detected by: file extension. Extensions: `.js`, `.jsx`, `.mjs`, `.cjs`.
- Parser: Tree-sitter JavaScript. Metric profile: `syntax-decisions-v1`.
- Details and limits: `src/codespyglass/languages/javascript/README.md`.
- Not measured for this language: `security.taint_flow`, `complexity.control_flow_graph`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Function metrics are graded from the highest value found in project source (generated, vendored and unknown-origin files are excluded, and so are test files, whose functions stay in the function evidence but do not grade production code health). A or B needs complete parsing of every applicable file.

| Grade | Complicated functions (`maintainability.branching`) | Long functions (`maintainability.function_length`) | Deeply nested logic (`maintainability.nesting`) |
|---|---|---|---|
| A | Every measured decision score is 5 or lower and applicable parsing is complete. | Every measured project function spans 50 lines or fewer and parsing is complete. | Every measured project function has at most 3 levels and parsing is complete. |
| B | All measured decision scores are 10 or lower, with at least one 6–10. | The longest project function spans 51–100 physical lines. | The deepest measured control flow has 4 levels. |
| C | The highest measured decision score is 11–20. | The longest project function spans 101–250 physical lines. | The deepest measured control flow has 5–6 levels. |
| D | The highest measured decision score is 21–49. | The longest project function spans 251–1,000 physical lines. | The deepest measured control flow has 7–9 levels. |
| F | The highest measured project-function decision score is at least 50. | At least one project function spans more than 1,000 physical lines. | Project-function control flow reaches at least 10 nested levels. |

#### Risky source patterns (`security.source_patterns`)

| Grade | Criterion |
|---|---|
| A | All applicable selected source checks completed with no candidates; this is not comprehensive security clearance. |
| B | Only low-severity source review candidates remain. |
| C | Selected medium/unknown-severity API or syntax candidates need contextual review. |
| D | A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy. |
| F | A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-JS-EVAL-001` | JavaScript eval API candidate | medium | medium |
| `SEC-JS-FUNCTION-001` | JavaScript Function constructor candidate | medium | medium |
| `SEC-JS-SHELL-001` | Node.js shell execution API candidate | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### Kotlin (`kotlin`)

- Detected by: file extension. Extensions: `.kt`, `.kts`.
- Parser: Tree-sitter Kotlin. Metric profile: `syntax-decisions-v1`.
- Details and limits: `src/codespyglass/languages/kotlin/README.md`.
- Not measured for this language: `security.taint_flow`, `complexity.control_flow_graph`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Function metrics are graded from the highest value found in project source (generated, vendored and unknown-origin files are excluded, and so are test files, whose functions stay in the function evidence but do not grade production code health). A or B needs complete parsing of every applicable file.

| Grade | Complicated functions (`maintainability.branching`) | Long functions (`maintainability.function_length`) | Deeply nested logic (`maintainability.nesting`) |
|---|---|---|---|
| A | Every measured decision score is 5 or lower and applicable parsing is complete. | Every measured project function spans 50 lines or fewer and parsing is complete. | Every measured project function has at most 3 levels and parsing is complete. |
| B | All measured decision scores are 10 or lower, with at least one 6–10. | The longest project function spans 51–100 physical lines. | The deepest measured control flow has 4 levels. |
| C | The highest measured decision score is 11–20. | The longest project function spans 101–250 physical lines. | The deepest measured control flow has 5–6 levels. |
| D | The highest measured decision score is 21–49. | The longest project function spans 251–1,000 physical lines. | The deepest measured control flow has 7–9 levels. |
| F | The highest measured project-function decision score is at least 50. | At least one project function spans more than 1,000 physical lines. | Project-function control flow reaches at least 10 nested levels. |

#### Risky source patterns (`security.source_patterns`)

| Grade | Criterion |
|---|---|
| A | All applicable selected source checks completed with no candidates; this is not comprehensive security clearance. |
| B | Only low-severity source review candidates remain. |
| C | Selected medium/unknown-severity API or syntax candidates need contextual review. |
| D | A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy. |
| F | A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-KOTLIN-HASH-WEAK-001` | Legacy MD5 or SHA-1 digest API candidate | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### PHP (`php`)

- Detected by: file extension. Extensions: `.php`.
- Parser: Tree-sitter PHP. Metric profile: `syntax-decisions-v1`.
- Details and limits: `src/codespyglass/languages/php/README.md`.
- Not measured for this language: `security.taint_flow`, `complexity.control_flow_graph`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Function metrics are graded from the highest value found in project source (generated, vendored and unknown-origin files are excluded, and so are test files, whose functions stay in the function evidence but do not grade production code health). A or B needs complete parsing of every applicable file.

| Grade | Complicated functions (`maintainability.branching`) | Long functions (`maintainability.function_length`) | Deeply nested logic (`maintainability.nesting`) |
|---|---|---|---|
| A | Every measured decision score is 5 or lower and applicable parsing is complete. | Every measured project function spans 50 lines or fewer and parsing is complete. | Every measured project function has at most 3 levels and parsing is complete. |
| B | All measured decision scores are 10 or lower, with at least one 6–10. | The longest project function spans 51–100 physical lines. | The deepest measured control flow has 4 levels. |
| C | The highest measured decision score is 11–20. | The longest project function spans 101–250 physical lines. | The deepest measured control flow has 5–6 levels. |
| D | The highest measured decision score is 21–49. | The longest project function spans 251–1,000 physical lines. | The deepest measured control flow has 7–9 levels. |
| F | The highest measured project-function decision score is at least 50. | At least one project function spans more than 1,000 physical lines. | Project-function control flow reaches at least 10 nested levels. |

#### Risky source patterns (`security.source_patterns`)

| Grade | Criterion |
|---|---|
| A | All applicable selected source checks completed with no candidates; this is not comprehensive security clearance. |
| B | Only low-severity source review candidates remain. |
| C | Selected medium/unknown-severity API or syntax candidates need contextual review. |
| D | A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy. |
| F | A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-PHP-DYNAMIC-EXEC-001` | PHP dynamic code execution construct detected | medium | medium |
| `SEC-PHP-UNSERIALIZE-001` | PHP deserialization API candidate detected | medium | medium |
| `SEC-PHP-SHELL-EXEC-001` | PHP shell execution API or operator detected | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### PowerShell (`powershell`)

- Detected by: file extension. Extensions: `.ps1`, `.psm1`, `.psd1`.
- Parser: Tree-sitter PowerShell. Metric profile: `syntax-decisions-v1`.
- Details and limits: `src/codespyglass/languages/powershell/README.md`.
- Not measured for this language: `security.taint_flow`, `complexity.control_flow_graph`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Function metrics are graded from the highest value found in project source (generated, vendored and unknown-origin files are excluded, and so are test files, whose functions stay in the function evidence but do not grade production code health). A or B needs complete parsing of every applicable file.

| Grade | Complicated functions (`maintainability.branching`) | Long functions (`maintainability.function_length`) | Deeply nested logic (`maintainability.nesting`) |
|---|---|---|---|
| A | Every measured decision score is 5 or lower and applicable parsing is complete. | Every measured project function spans 50 lines or fewer and parsing is complete. | Every measured project function has at most 3 levels and parsing is complete. |
| B | All measured decision scores are 10 or lower, with at least one 6–10. | The longest project function spans 51–100 physical lines. | The deepest measured control flow has 4 levels. |
| C | The highest measured decision score is 11–20. | The longest project function spans 101–250 physical lines. | The deepest measured control flow has 5–6 levels. |
| D | The highest measured decision score is 21–49. | The longest project function spans 251–1,000 physical lines. | The deepest measured control flow has 7–9 levels. |
| F | The highest measured project-function decision score is at least 50. | At least one project function spans more than 1,000 physical lines. | Project-function control flow reaches at least 10 nested levels. |

#### Risky source patterns (`security.source_patterns`)

| Grade | Criterion |
|---|---|
| A | All applicable selected source checks completed with no candidates; this is not comprehensive security clearance. |
| B | Only low-severity source review candidates remain. |
| C | Selected medium/unknown-severity API or syntax candidates need contextual review. |
| D | A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy. |
| F | A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-POWERSHELL-INVOKE-EXPRESSION-001` | PowerShell Invoke-Expression command candidate | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### Python (`python`)

- Detected by: file extension. Extensions: `.py`, `.pyi`.
- Parser: Python ast. Metric profile: `syntax-decisions-v1`.
- Details and limits: `src/codespyglass/languages/python/README.md`.
- Not measured for this language: `security.taint_flow`, `complexity.control_flow_graph`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Function metrics are graded from the highest value found in project source (generated, vendored and unknown-origin files are excluded, and so are test files, whose functions stay in the function evidence but do not grade production code health). A or B needs complete parsing of every applicable file.

| Grade | Complicated functions (`maintainability.branching`) | Long functions (`maintainability.function_length`) | Deeply nested logic (`maintainability.nesting`) |
|---|---|---|---|
| A | Every measured decision score is 5 or lower and applicable parsing is complete. | Every measured project function spans 50 lines or fewer and parsing is complete. | Every measured project function has at most 3 levels and parsing is complete. |
| B | All measured decision scores are 10 or lower, with at least one 6–10. | The longest project function spans 51–100 physical lines. | The deepest measured control flow has 4 levels. |
| C | The highest measured decision score is 11–20. | The longest project function spans 101–250 physical lines. | The deepest measured control flow has 5–6 levels. |
| D | The highest measured decision score is 21–49. | The longest project function spans 251–1,000 physical lines. | The deepest measured control flow has 7–9 levels. |
| F | The highest measured project-function decision score is at least 50. | At least one project function spans more than 1,000 physical lines. | Project-function control flow reaches at least 10 nested levels. |

#### Risky source patterns (`security.source_patterns`)

| Grade | Criterion |
|---|---|
| A | All applicable selected source checks completed with no candidates; this is not comprehensive security clearance. |
| B | Only low-severity source review candidates remain. |
| C | Selected medium/unknown-severity API or syntax candidates need contextual review. |
| D | A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy. |
| F | A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-PY-DYNAMIC-EXEC-001` | Python dynamic code execution API detected | medium | medium |
| `SEC-PY-PICKLE-LOAD-001` | Python pickle deserialization API detected | medium | medium |
| `SEC-PY-SUBPROCESS-SHELL-001` | Python subprocess shell mode detected | medium | medium |
| `SEC-PY-OS-SHELL-001` | Python os shell command API detected | medium | medium |
| `SEC-PY-TEMPFILE-MKTEMP-001` | Insecure temporary filename generation API detected | medium | high |
| `SEC-PY-TLS-VERIFY-DISABLED-001` | TLS certificate verification disabled in HTTP client call | medium | high |
| `SEC-PY-HASH-WEAK-001` | Legacy MD5 or SHA-1 hash constructor detected | medium | medium |
| `SEC-PY-YAML-UNSAFE-LOAD-001` | PyYAML load call uses an unsafe or unspecified loader | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### Ruby (`ruby`)

- Detected by: file extension. Extensions: `.rb`.
- Parser: Tree-sitter Ruby. Metric profile: `syntax-decisions-v1`.
- Details and limits: `src/codespyglass/languages/ruby/README.md`.
- Not measured for this language: `security.taint_flow`, `complexity.control_flow_graph`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Function metrics are graded from the highest value found in project source (generated, vendored and unknown-origin files are excluded, and so are test files, whose functions stay in the function evidence but do not grade production code health). A or B needs complete parsing of every applicable file.

| Grade | Complicated functions (`maintainability.branching`) | Long functions (`maintainability.function_length`) | Deeply nested logic (`maintainability.nesting`) |
|---|---|---|---|
| A | Every measured decision score is 5 or lower and applicable parsing is complete. | Every measured project function spans 50 lines or fewer and parsing is complete. | Every measured project function has at most 3 levels and parsing is complete. |
| B | All measured decision scores are 10 or lower, with at least one 6–10. | The longest project function spans 51–100 physical lines. | The deepest measured control flow has 4 levels. |
| C | The highest measured decision score is 11–20. | The longest project function spans 101–250 physical lines. | The deepest measured control flow has 5–6 levels. |
| D | The highest measured decision score is 21–49. | The longest project function spans 251–1,000 physical lines. | The deepest measured control flow has 7–9 levels. |
| F | The highest measured project-function decision score is at least 50. | At least one project function spans more than 1,000 physical lines. | Project-function control flow reaches at least 10 nested levels. |

#### Risky source patterns (`security.source_patterns`)

| Grade | Criterion |
|---|---|
| A | All applicable selected source checks completed with no candidates; this is not comprehensive security clearance. |
| B | Only low-severity source review candidates remain. |
| C | Selected medium/unknown-severity API or syntax candidates need contextual review. |
| D | A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy. |
| F | A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-RUBY-EVAL-001` | Ruby dynamic evaluation API candidate | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### Rust (`rust`)

- Detected by: file extension. Extensions: `.rs`.
- Parser: Tree-sitter Rust. Metric profile: `syntax-decisions-v1`.
- Details and limits: `src/codespyglass/languages/rust/README.md`.
- Not measured for this language: `security.taint_flow`, `complexity.control_flow_graph`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Function metrics are graded from the highest value found in project source (generated, vendored and unknown-origin files are excluded, and so are test files, whose functions stay in the function evidence but do not grade production code health). A or B needs complete parsing of every applicable file.

| Grade | Complicated functions (`maintainability.branching`) | Long functions (`maintainability.function_length`) | Deeply nested logic (`maintainability.nesting`) |
|---|---|---|---|
| A | Every measured decision score is 5 or lower and applicable parsing is complete. | Every measured project function spans 50 lines or fewer and parsing is complete. | Every measured project function has at most 3 levels and parsing is complete. |
| B | All measured decision scores are 10 or lower, with at least one 6–10. | The longest project function spans 51–100 physical lines. | The deepest measured control flow has 4 levels. |
| C | The highest measured decision score is 11–20. | The longest project function spans 101–250 physical lines. | The deepest measured control flow has 5–6 levels. |
| D | The highest measured decision score is 21–49. | The longest project function spans 251–1,000 physical lines. | The deepest measured control flow has 7–9 levels. |
| F | The highest measured project-function decision score is at least 50. | At least one project function spans more than 1,000 physical lines. | Project-function control flow reaches at least 10 nested levels. |

#### Risky source patterns (`security.source_patterns`)

| Grade | Criterion |
|---|---|
| A | All applicable selected source checks completed with no candidates; this is not comprehensive security clearance. |
| B | Only low-severity source review candidates remain. |
| C | Selected medium/unknown-severity API or syntax candidates need contextual review. |
| D | A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy. |
| F | A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-RUST-UNSAFE-001` | Rust explicit unsafe boundary review candidate | low | high |
| `SEC-RUST-FFI-001` | Rust external ABI declaration review candidate | low | high |

Every rule here is low severity, so a match alone gives B (low-severity review candidates remain).

### Scala (`scala`)

- Detected by: file extension. Extensions: `.scala`.
- Parser: Tree-sitter Scala. Metric profile: `syntax-decisions-v1`.
- Details and limits: `src/codespyglass/languages/scala/README.md`.
- Not measured for this language: `security.taint_flow`, `complexity.control_flow_graph`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Function metrics are graded from the highest value found in project source (generated, vendored and unknown-origin files are excluded, and so are test files, whose functions stay in the function evidence but do not grade production code health). A or B needs complete parsing of every applicable file.

| Grade | Complicated functions (`maintainability.branching`) | Long functions (`maintainability.function_length`) | Deeply nested logic (`maintainability.nesting`) |
|---|---|---|---|
| A | Every measured decision score is 5 or lower and applicable parsing is complete. | Every measured project function spans 50 lines or fewer and parsing is complete. | Every measured project function has at most 3 levels and parsing is complete. |
| B | All measured decision scores are 10 or lower, with at least one 6–10. | The longest project function spans 51–100 physical lines. | The deepest measured control flow has 4 levels. |
| C | The highest measured decision score is 11–20. | The longest project function spans 101–250 physical lines. | The deepest measured control flow has 5–6 levels. |
| D | The highest measured decision score is 21–49. | The longest project function spans 251–1,000 physical lines. | The deepest measured control flow has 7–9 levels. |
| F | The highest measured project-function decision score is at least 50. | At least one project function spans more than 1,000 physical lines. | Project-function control flow reaches at least 10 nested levels. |

#### Risky source patterns (`security.source_patterns`)

| Grade | Criterion |
|---|---|
| A | All applicable selected source checks completed with no candidates; this is not comprehensive security clearance. |
| B | Only low-severity source review candidates remain. |
| C | Selected medium/unknown-severity API or syntax candidates need contextual review. |
| D | A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy. |
| F | A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-SCALA-HASH-WEAK-001` | Legacy MD5 or SHA-1 digest API candidate | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### SQL (`sql`)

- Detected by: file extension. Extensions: `.sql`, `.tsql`, `.pgsql`, `.psql`, `.pls`, `.plsql`, `.pks`, `.pkb`.
- Parser: SQLFluff raw Lexer/Parser. Metric profile: `sql-static-v1`.
- Details and limits: `src/codespyglass/languages/sql/README.md`.
- Counted but not graded: `sql.statements.count`, `sql.query.joins.count`, `sql.query.subqueries.count`, `sql.schema.tables.count`, `sql.schema.constraints.count`, `sql.routines.count`.
- Not measured for this language: `security.taint_flow`, `complexity.control_flow_graph`, `sql.routine.control_flow`, `sql.execution.performance`, `sql.tenancy.enforcement`, `sql.dynamic_queries`, `sql.template.rendering`.

#### Graded metrics

Complicated functions, Long functions and Deeply nested logic are not graded for this language. Reason declared by the bundle: Declarative SQL uses query/schema metrics; procedural callable complexity is not assessed by this profile.

#### Risky source patterns (`security.source_patterns`)

| Grade | Criterion |
|---|---|
| A | All applicable selected source checks completed with no candidates; this is not comprehensive security clearance. |
| B | Only low-severity source review candidates remain. |
| C | Selected medium/unknown-severity API or syntax candidates need contextual review. |
| D | A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy. |
| F | A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-SQL-WRITE-NO-WHERE-001` | SQL write statement has no WHERE clause | medium | high |
| `SEC-SQL-GRANT-PUBLIC-001` | SQL privilege granted to PUBLIC | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### TypeScript (`typescript`)

- Detected by: file extension. Extensions: `.ts`, `.tsx`, `.mts`, `.cts`.
- Parser: Tree-sitter TypeScript/TSX. Metric profile: `syntax-decisions-v1`.
- Details and limits: `src/codespyglass/languages/typescript/README.md`.
- Not measured for this language: `security.taint_flow`, `complexity.control_flow_graph`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Function metrics are graded from the highest value found in project source (generated, vendored and unknown-origin files are excluded, and so are test files, whose functions stay in the function evidence but do not grade production code health). A or B needs complete parsing of every applicable file.

| Grade | Complicated functions (`maintainability.branching`) | Long functions (`maintainability.function_length`) | Deeply nested logic (`maintainability.nesting`) |
|---|---|---|---|
| A | Every measured decision score is 5 or lower and applicable parsing is complete. | Every measured project function spans 50 lines or fewer and parsing is complete. | Every measured project function has at most 3 levels and parsing is complete. |
| B | All measured decision scores are 10 or lower, with at least one 6–10. | The longest project function spans 51–100 physical lines. | The deepest measured control flow has 4 levels. |
| C | The highest measured decision score is 11–20. | The longest project function spans 101–250 physical lines. | The deepest measured control flow has 5–6 levels. |
| D | The highest measured decision score is 21–49. | The longest project function spans 251–1,000 physical lines. | The deepest measured control flow has 7–9 levels. |
| F | The highest measured project-function decision score is at least 50. | At least one project function spans more than 1,000 physical lines. | Project-function control flow reaches at least 10 nested levels. |

#### Risky source patterns (`security.source_patterns`)

| Grade | Criterion |
|---|---|
| A | All applicable selected source checks completed with no candidates; this is not comprehensive security clearance. |
| B | Only low-severity source review candidates remain. |
| C | Selected medium/unknown-severity API or syntax candidates need contextual review. |
| D | A high-severity source issue has high-confidence concrete evidence; review reachability before choosing the remedy. |
| F | A critical source issue has explicit validated/confirmed evidence; syntax presence alone cannot trigger this level. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-TS-EVAL-001` | TypeScript eval API candidate | medium | medium |
| `SEC-TS-FUNCTION-001` | TypeScript Function constructor candidate | medium | medium |
| `SEC-TS-SHELL-001` | Node.js shell execution API candidate | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### Bicep (`bicep`)

- Detected by: path context (the file name or location, not the extension alone). Extensions: `.bicep`.
- Parser: Tree-sitter Bicep. Metric profile: `infrastructure-static-v1`.
- Details and limits: `src/codespyglass/languages/bicep/README.md`.
- Counted but not graded: `infrastructure.documents.count`, `infrastructure.resources.count`, `infrastructure.dependencies.count`.
- Not measured for this language: `security.taint_flow`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Complicated functions, Long functions and Deeply nested logic are not graded for this language. Reason declared by the bundle: Declarative infrastructure uses resource/configuration metrics, not callable complexity.

#### Infrastructure settings to review (`infrastructure.configuration`)

| Grade | Criterion |
|---|---|
| A | Every applicable selected static infrastructure check completed without candidates; deployed state is outside this rating. |
| B | Only low-severity infrastructure candidates remain. |
| C | Selected configuration candidates need deployment-context review. |
| D | A selected high-severity, high-confidence infrastructure setting needs prompt review. |
| F | A critical infrastructure issue has explicit validated/confirmed evidence; a public literal alone is not enough. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-BICEP-PUBLIC-SOURCE-001` | Bicep broad network source candidate | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### CI configuration (`ci`)

- Detected by: path context (the file name or location, not the extension alone). Extensions: `.yaml`, `.yml`.
- Parser: PyYAML inert node composer. Metric profile: `infrastructure-static-v1`.
- Details and limits: `src/codespyglass/languages/ci/README.md`.
- Counted but not graded: `infrastructure.documents.count`, `infrastructure.commands.count`, `infrastructure.dependencies.count`.
- Not measured for this language: `security.taint_flow`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Complicated functions, Long functions and Deeply nested logic are not graded for this language. Reason declared by the bundle: Declarative infrastructure uses resource/configuration metrics, not callable complexity.

#### Infrastructure settings to review (`infrastructure.configuration`)

| Grade | Criterion |
|---|---|
| A | Every applicable selected static infrastructure check completed without candidates; deployed state is outside this rating. |
| B | Only low-severity infrastructure candidates remain. |
| C | Selected configuration candidates need deployment-context review. |
| D | A selected high-severity, high-confidence infrastructure setting needs prompt review. |
| F | A critical infrastructure issue has explicit validated/confirmed evidence; a public literal alone is not enough. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-CI-GITHUB-WRITEALL-001` | GitHub Actions write-all token permission candidate | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### CloudFormation (`cloudformation`)

- Detected by: path context (the file name or location, not the extension alone). Extensions: `.yaml`, `.yml`, `.json`, `.template`.
- Parser: PyYAML inert node composer. Metric profile: `infrastructure-static-v1`.
- Details and limits: `src/codespyglass/languages/cloudformation/README.md`.
- Counted but not graded: `infrastructure.documents.count`, `infrastructure.resources.count`.
- Not measured for this language: `security.taint_flow`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Complicated functions, Long functions and Deeply nested logic are not graded for this language. Reason declared by the bundle: Declarative infrastructure uses resource/configuration metrics, not callable complexity.

#### Infrastructure settings to review (`infrastructure.configuration`)

| Grade | Criterion |
|---|---|
| A | Every applicable selected static infrastructure check completed without candidates; deployed state is outside this rating. |
| B | Only low-severity infrastructure candidates remain. |
| C | Selected configuration candidates need deployment-context review. |
| D | A selected high-severity, high-confidence infrastructure setting needs prompt review. |
| F | A critical infrastructure issue has explicit validated/confirmed evidence; a public literal alone is not enough. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-CLOUDFORMATION-PUBLIC-INGRESS-001` | CloudFormation broad ingress candidate | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### Dockerfile (`dockerfile`)

- Detected by: path context (the file name or location, not the extension alone). Extensions: none.
- Parser: Tree-sitter Dockerfile (bundled grammar). Metric profile: `infrastructure-static-v1`.
- Details and limits: `src/codespyglass/languages/dockerfile/README.md`.
- Counted but not graded: `infrastructure.documents.count`, `infrastructure.commands.count`, `infrastructure.dependencies.count`.
- Not measured for this language: `security.taint_flow`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Complicated functions, Long functions and Deeply nested logic are not graded for this language. Reason declared by the bundle: Declarative infrastructure uses resource/configuration metrics, not callable complexity.

#### Infrastructure settings to review (`infrastructure.configuration`)

| Grade | Criterion |
|---|---|
| A | Every applicable selected static infrastructure check completed without candidates; deployed state is outside this rating. |
| B | Only low-severity infrastructure candidates remain. |
| C | Selected configuration candidates need deployment-context review. |
| D | A selected high-severity, high-confidence infrastructure setting needs prompt review. |
| F | A critical infrastructure issue has explicit validated/confirmed evidence; a public literal alone is not enough. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-DOCKERFILE-LATEST-001` | Dockerfile floating latest base-image candidate | medium | medium |
| `SEC-DOCKERFILE-ROOT-001` | Dockerfile explicit root-user candidate | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### Helm static chart metadata (`helm`)

- Detected by: path context (the file name or location, not the extension alone). Extensions: `.yaml`, `.yml`, `.tpl`, `.lock`.
- Parser: PyYAML inert node composer. Metric profile: `infrastructure-static-v1`.
- Details and limits: `src/codespyglass/languages/helm/README.md`.
- Counted but not graded: `infrastructure.documents.count`, `infrastructure.dependencies.count`.
- Not measured for this language: `security.taint_flow`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Complicated functions, Long functions and Deeply nested logic are not graded for this language. Reason declared by the bundle: Declarative infrastructure uses resource/configuration metrics, not callable complexity.

#### Infrastructure settings to review (`infrastructure.configuration`)

| Grade | Criterion |
|---|---|
| A | Every applicable selected static infrastructure check completed without candidates; deployed state is outside this rating. |
| B | Only low-severity infrastructure candidates remain. |
| C | Selected configuration candidates need deployment-context review. |
| D | A selected high-severity, high-confidence infrastructure setting needs prompt review. |
| F | A critical infrastructure issue has explicit validated/confirmed evidence; a public literal alone is not enough. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-HELM-HTTP-REPOSITORY-001` | Helm cleartext chart repository candidate | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### Kubernetes manifests (`kubernetes`)

- Detected by: path context (the file name or location, not the extension alone). Extensions: `.yaml`, `.yml`, `.json`.
- Parser: PyYAML inert node composer. Metric profile: `infrastructure-static-v1`.
- Details and limits: `src/codespyglass/languages/kubernetes/README.md`.
- Counted but not graded: `infrastructure.documents.count`, `infrastructure.resources.count`, `infrastructure.dependencies.count`.
- Not measured for this language: `security.taint_flow`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Complicated functions, Long functions and Deeply nested logic are not graded for this language. Reason declared by the bundle: Declarative infrastructure uses resource/configuration metrics, not callable complexity.

#### Infrastructure settings to review (`infrastructure.configuration`)

| Grade | Criterion |
|---|---|
| A | Every applicable selected static infrastructure check completed without candidates; deployed state is outside this rating. |
| B | Only low-severity infrastructure candidates remain. |
| C | Selected configuration candidates need deployment-context review. |
| D | A selected high-severity, high-confidence infrastructure setting needs prompt review. |
| F | A critical infrastructure issue has explicit validated/confirmed evidence; a public literal alone is not enough. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-KUBERNETES-PRIVILEGED-001` | Kubernetes privileged-container candidate | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

### Terraform / HCL (`terraform`)

- Detected by: path context (the file name or location, not the extension alone). Extensions: `.tf`, `.json`, `.hcl`.
- Parser: Tree-sitter HCL. Metric profile: `infrastructure-static-v1`.
- Details and limits: `src/codespyglass/languages/terraform/README.md`.
- Counted but not graded: `infrastructure.documents.count`, `infrastructure.resources.count`, `infrastructure.dependencies.count`.
- Not measured for this language: `security.taint_flow`, `coverage.runtime`, `observability.runtime`.

#### Graded metrics

Complicated functions, Long functions and Deeply nested logic are not graded for this language. Reason declared by the bundle: Declarative infrastructure uses resource/configuration metrics, not callable complexity.

#### Infrastructure settings to review (`infrastructure.configuration`)

| Grade | Criterion |
|---|---|
| A | Every applicable selected static infrastructure check completed without candidates; deployed state is outside this rating. |
| B | Only low-severity infrastructure candidates remain. |
| C | Selected configuration candidates need deployment-context review. |
| D | A selected high-severity, high-confidence infrastructure setting needs prompt review. |
| F | A critical infrastructure issue has explicit validated/confirmed evidence; a public literal alone is not enough. |

Review rules that feed this metric:

| Rule | Title | Severity | Confidence |
|---|---|---|---|
| `SEC-TERRAFORM-PUBLIC-CIDR-001` | Terraform broad CIDR review candidate | medium | medium |

A match on a medium-severity rule gives C (candidates need contextual review). A syntax match cannot reach D or F on its own: those need concrete high-confidence or validated evidence from a reviewer.

## Derived signals in the executive brief

These signals come from Git history, hosted pull-request and issue data, Azure DevOps and GitHub delivery evidence, and the module map, not from the metric rubrics above. Numbers are the defaults from `src/codespyglass/data/insight-thresholds-v1.json`. Any of them can be changed with `--thresholds FILE`; the report lists the values it used. A signal that does not meet any row below produces no grade.

### Security

| Signal | Grade | Condition | Notes |
|---|---|---|---|
| Open critical or high-severity security alerts | D | At least one open critical alert or open secret-scanning alert, or an open high-severity alert older than 30 days (GitHub only; Azure DevOps alert age is not read). | Azure DevOps Advanced Security (Read), or GitHub Dependabot, code scanning and secret scanning alerts (Read), only where the scanner is enabled; not enabled is never graded here. On GitHub only alerts in application code count (Dependabot: runtime or unknown scope); alerts in tests, scripts and tooling, generated and vendored or third-party code are reported separately and never graded. Secret-scanning alerts from custom patterns, which match text an organisation defined, are counted separately and never graded. |
| Open critical or high-severity security alerts | C | Open high-severity alerts, none critical, secret or older than the limit. | Only where a scanner is enabled. |
| No open high-severity security alerts | B | A scanner is enabled and no critical, high or secret alert is open. | Only where a scanner is enabled. |
| GitHub security features are off | D | Every judged feature is off or not set up in every judged repository. | GitHub only. Public repositories are judged on Dependabot alerts, secret scanning and code scanning (all free); private ones on Dependabot alerts only. A feature that the token cannot read is never judged. |
| Some free GitHub security features are off | C | At least one judged feature is on and at least one is off. | GitHub only. Public repositories are judged on Dependabot alerts, secret scanning and code scanning (all free); private ones on Dependabot alerts only. A feature that the token cannot read is never judged. |
| Free GitHub security features are on | A | Every judged feature is on. | GitHub only. Public repositories are judged on Dependabot alerts, secret scanning and code scanning (all free); private ones on Dependabot alerts only. A feature that the token cannot read is never judged. |

### Testing

| Signal | Grade | Condition | Notes |
|---|---|---|---|
| Code changes rarely come with tests | D | Share of source-changing commits that also change a test is below 10%. | Heuristic. Needs `tests.min_source_commits` source-changing commits. Not raised when at least `tests.inline_language_share` of them change Rust source, whose unit tests sit inline in the same file. |
| Tests accompany only some changes | C | Share is at least 10% and below 25%. | Heuristic. Needs `tests.min_source_commits` source-changing commits. Not raised when at least `tests.inline_language_share` of them change Rust source, whose unit tests sit inline in the same file. |
| Tests change alongside code | B | Share is at least 40% and below 60%. Shares between the 'some' and 'good' limits produce no signal. | Heuristic. Needs `tests.min_source_commits` source-changing commits. |
| Tests change alongside code | A | Share is at least 60%. | Heuristic. Needs `tests.min_source_commits` source-changing commits. |
| Failing tests do not fail the pipeline | C | A pipeline's successful runs carry more than 10% and at most 50% of tests that did not pass. | Azure DevOps Test Management (Read). Judged per pipeline with at least `published_tests.min_results` results in successful runs. |
| Failing tests do not fail the pipeline | D | A pipeline's successful runs carry more than 50% of tests that did not pass. | Azure DevOps Test Management (Read). Judged per pipeline with at least `published_tests.min_results` results in successful runs. |
| Published tests pass in successful pipeline runs | B | No judged pipeline's successful runs carry more than 10% of tests that did not pass. | Azure DevOps Test Management (Read). Judged per pipeline with at least `published_tests.min_results` results in successful runs. |

### Code health

| Signal | Grade | Condition | Notes |
|---|---|---|---|
| Complex files are also the most frequently changed | C | At least one hotspot file (test files are not counted): 4 or more commits in the last year and a function decision score of 15 or more. Fewer than 5 such files. |  |
| Complex files are also the most frequently changed | D | 5 or more hotspot files. |  |

### Architecture

| Signal | Grade | Condition | Notes |
|---|---|---|---|
| Modules depend on each other in a cycle | C | A dependency cycle exists and the largest links fewer than 6 modules. | Needs at least one production import relationship between modules; imports from tests, build configuration and scripts/ or tools/ folders never close a cycle. |
| Modules depend on each other in a cycle | D | The largest dependency cycle links at least 6 modules. | Needs at least one production import relationship between modules; imports from tests, build configuration and scripts/ or tools/ folders never close a cycle. |
| Module dependencies flow one way | A | Production import relationships exist between modules and contain no cycles. |  |
| Files in separate modules always change together | C | At least 3 file pairs in different modules without an import link change together in at least 5 commits and 60% of the less-changed file's commits. | Heuristic, from Git history. |

### Delivery process

| Signal | Grade | Condition | Notes |
|---|---|---|---|
| Changes merge without independent review | D | Share of merged pull requests with an independent review is below 20%. | Needs at least 5 merged pull requests (hosted data). |
| Code review is inconsistent | C | Independent review share is at least 20% and below 60%. | Needs at least 5 merged pull requests (hosted data). |
| Changes are independently reviewed | B | Independent review share is at least 60% and below 90%. | Needs at least 5 merged pull requests (hosted data). |
| Changes are independently reviewed | A | Independent review share is at least 90%. | Needs at least 5 merged pull requests (hosted data). |
| Pull requests are often very large | C | More than 25% of merged pull requests change more than 1,000 lines. No better grade is given for this signal. | Needs at least 5 merged pull requests (hosted data). |
| Reviewed changes merge quickly | A | Median open-to-merge time is at most 48 hours and the independent review share is at least 60%. | Needs at least 5 merged pull requests (hosted data). |
| The issue backlog is going stale | C | At least 20 issues are open and more than 50% of them have had no update for more than 90 days. | Needs at least the minimum issue count (`issues.min_total`) from hosted data. |
| Issues are tracked and closed promptly | A | The backlog is not stale, the median time to close is at most 14 days, and no more than 20 issues are open. | Needs at least the minimum issue count (`issues.min_total`) from hosted data. |
| No visible review flow in Git history | C | Fewer than the minimum merged pull requests are known, Git history shows changes landing directly on the main branch (fewer than 10% of mainline commits carry a merge or pull-request marker), and there are at least 30 commits. | Heuristic, from Git history. |
| Some branches live for weeks before merging | C | The 90th-percentile branch lifetime is above 21 days. | Needs `branches.min_measured` merged branches with a measurable lifetime. |
| Work is integrated in small, short-lived branches | A | The 90th-percentile lifetime is not above the long-tail limit and the median lifetime is at most 3 days. | Needs `branches.min_measured` merged branches with a measurable lifetime. |
| Stale unmerged branches are accumulating | B | At least 5 unmerged branches have had no commit for more than 90 days, and fewer than 15. |  |
| Stale unmerged branches are accumulating | C | At least 15 unmerged branches have had no commit for more than 90 days. |  |
| Changes are reverted unusually often | C | More than 3% of commits are reverts. | Heuristic, from Git history. |
| Default branches can be changed without a required build or review | D | Fewer than 50% require a passing build or a reviewer to merge. | Azure DevOps branch policies (Code Read) or GitHub rulesets and branch protection (Metadata Read; classic-protection details need Administration Read). Share of scanned hosted repositories in which the local scan found source files; only enabled, blocking policies or active rules covering the default branch count. A protected GitHub default branch whose classic-protection details the token cannot read is left out of the share: its settings are unknown, not missing. |
| Merge gates on default branches are incomplete | C | At least 50% require a build or a reviewer, but fewer than 50% require both. | Azure DevOps branch policies (Code Read) or GitHub rulesets and branch protection (Metadata Read; classic-protection details need Administration Read). Share of scanned hosted repositories in which the local scan found source files; only enabled, blocking policies or active rules covering the default branch count. A protected GitHub default branch whose classic-protection details the token cannot read is left out of the share: its settings are unknown, not missing. |
| Most default branches require a build and a reviewer | B | At least 50% and below 100% require both. | Azure DevOps branch policies (Code Read) or GitHub rulesets and branch protection (Metadata Read; classic-protection details need Administration Read). Share of scanned hosted repositories in which the local scan found source files; only enabled, blocking policies or active rules covering the default branch count. A protected GitHub default branch whose classic-protection details the token cannot read is left out of the share: its settings are unknown, not missing. |
| Every default branch requires a build and a reviewer | A | At least 100% require both a build and a reviewer. | Azure DevOps branch policies (Code Read) or GitHub rulesets and branch protection (Metadata Read; classic-protection details need Administration Read). Share of scanned hosted repositories in which the local scan found source files; only enabled, blocking policies or active rules covering the default branch count. A protected GitHub default branch whose classic-protection details the token cannot read is left out of the share: its settings are unknown, not missing. |
| Pipelines do not run for every repository with code | D | The share is below 50%. | Azure DevOps pipelines (Build Read) or GitHub Actions workflows (Actions Read). Share of scanned hosted repositories with source files that have a pipeline or workflow whose last run is within `ci_runs.silent_days`. A GitHub repository with no workflow also counts when at least `pr_checks.min_merged` pull requests merged into its default branch and no more than `pr_checks.unchecked_share_warn` of them lacked a passing check whose name reads as a test (a heuristic; a CLA or preview status alone does not count, and nor does a check named only for its system, such as `buildkite/pipeline`): CI that runs outside GitHub Actions (Prow, Buildkite, Jenkins). When every repository with code ran CI, a missing CI file then leaves Build and test automation at level 4 in the brief, not level 2. |
| Pipelines do not run for every repository with code | C | The share is at least 50% and below 100%. | Azure DevOps pipelines (Build Read) or GitHub Actions workflows (Actions Read). Share of scanned hosted repositories with source files that have a pipeline or workflow whose last run is within `ci_runs.silent_days`. A GitHub repository with no workflow also counts when at least `pr_checks.min_merged` pull requests merged into its default branch and no more than `pr_checks.unchecked_share_warn` of them lacked a passing check whose name reads as a test (a heuristic; a CLA or preview status alone does not count, and nor does a check named only for its system, such as `buildkite/pipeline`): CI that runs outside GitHub Actions (Prow, Buildkite, Jenkins). When every repository with code ran CI, a missing CI file then leaves Build and test automation at level 4 in the brief, not level 2. |
| Pipelines run for every repository with code | A | The share is at least 100%. | Azure DevOps pipelines (Build Read) or GitHub Actions workflows (Actions Read). Share of scanned hosted repositories with source files that have a pipeline or workflow whose last run is within `ci_runs.silent_days`. A GitHub repository with no workflow also counts when at least `pr_checks.min_merged` pull requests merged into its default branch and no more than `pr_checks.unchecked_share_warn` of them lacked a passing check whose name reads as a test (a heuristic; a CLA or preview status alone does not count, and nor does a check named only for its system, such as `buildkite/pipeline`): CI that runs outside GitHub Actions (Prow, Buildkite, Jenkins). When every repository with code ran CI, a missing CI file then leaves Build and test automation at level 4 in the brief, not level 2. |
| Some enabled pipelines no longer run | C | At least 25% of enabled pipelines have no run in 90 days or never ran. | Heuristic. Per Azure DevOps project or GitHub repository; a silent pipeline may be retired on purpose. GitHub-managed workflows are not counted. |
| Some enabled pipelines no longer run | B | At least one enabled pipeline is silent, but fewer than 25% of them. | Heuristic. Per Azure DevOps project or GitHub repository; a silent pipeline may be retired on purpose. |
| Every enabled pipeline has run recently | A | Every enabled pipeline ran within 90 days. | Per Azure DevOps project or GitHub repository. |
| The default branch often fails its pipeline | C | More than 10% and at most 25% of default-branch runs failed. | Needs at least `ci_runs.min_runs` default-branch runs from Azure DevOps Analytics (Read) or GitHub Actions run history; not graded from the Build API's recent runs, nor from a GitHub run window read in full for fewer than 90 days (a partial window of 90 days or more is graded and names the span it covers). |
| The default branch often fails its pipeline | D | More than 25% of default-branch runs failed. | Needs at least `ci_runs.min_runs` default-branch runs from Azure DevOps Analytics (Read) or GitHub Actions run history; not graded from the Build API's recent runs, nor from a GitHub run window read in full for fewer than 90 days (a partial window of 90 days or more is graded and names the span it covers). |
| The default branch stays green | A | At most 10% of default-branch runs failed (canceled runs are not failures). | Needs at least `ci_runs.min_runs` default-branch runs from Azure DevOps Analytics (Read) or GitHub Actions run history; not graded from the Build API's recent runs, nor from a GitHub run window read in full for fewer than 90 days (a partial window of 90 days or more is graded and names the span it covers). |
| Broken default-branch builds stay broken | C | The median time from a failed default-branch run to the pipeline's next success is above 2 days, or a failure has gone unrecovered for longer. | Needs at least `ci_runs.min_runs` default-branch runs from Azure DevOps Analytics (Read) or GitHub Actions run history; not graded from the Build API's recent runs, nor from a GitHub run window read in full for fewer than 90 days (a partial window of 90 days or more is graded and names the span it covers). |
| Deployment approvals hold releases for days | C | A pending approval is older than 3 days, or the median approval-gate wait in the sampled runs is above 24 hours. | Azure DevOps (Build Read): pending approvals and waits sampled from the latest run of up to 10 pipelines. GitHub (Actions Read): workflow runs waiting for an environment approval now; past waits are not read. |
| Pull requests merge without passing checks | D | More than 30% of merged pull requests had failing, missing or unfinished checks at merge. | GitHub only (Pull requests, Checks and Commit statuses Read). Pull requests merged into the default branch within `pr_checks.window_days`, judged on their last commit's checks at the merge time; needs at least `pr_checks.min_merged` of them. |
| Pull requests merge without passing checks | C | More than 10% and at most 30% of merged pull requests had failing, missing or unfinished checks at merge. | GitHub only (Pull requests, Checks and Commit statuses Read). Pull requests merged into the default branch within `pr_checks.window_days`, judged on their last commit's checks at the merge time; needs at least `pr_checks.min_merged` of them. |
| Merged pull requests passed their checks | A | At most 10% of merged pull requests lacked passing checks at merge. | GitHub only (Pull requests, Checks and Commit statuses Read). Pull requests merged into the default branch within `pr_checks.window_days`, judged on their last commit's checks at the merge time; needs at least `pr_checks.min_merged` of them. |
| Pull requests merge with open review concerns | C | More than 10% of merged pull requests merged while a reviewer's last review requested changes or a review thread was unresolved. | GitHub only (Pull requests, Checks and Commit statuses Read). Pull requests merged into the default branch within `pr_checks.window_days`, judged on their last commit's checks at the merge time; needs at least `pr_checks.min_merged` of them. No positive grade: settled concerns say nothing about review depth. |

### Team & knowledge

| Signal | Grade | Condition | Notes |
|---|---|---|---|
| One person carries most of the work | D | One account covers half of the commits in the last year (bus factor 1). | Shown as 'A single maintainer carries all of the work' when only one account committed. Not graded under the AI-assisted delivery reading. |
| Knowledge is concentrated in two people | C | Two accounts cover half of the commits in the last year. | Not graded under the AI-assisted delivery reading. |
| Work is spread across several contributors | B | At least 3 and fewer than 4 accounts are needed to cover half of the commits in the last year. | Not graded under the AI-assisted delivery reading. |
| Work is spread across several contributors | A | At least 4 accounts are needed to cover half of the commits in the last year. | Not graded under the AI-assisted delivery reading. |
| Most of the code was written by people who are no longer active | D | At least 50% of changed lines came from accounts with no commit in the last 180 days of history. | Heuristic. Aliases are not merged. Not graded under the AI-assisted delivery reading. |
| Whole modules have effectively one author | C | At least one module is single-author (one account made 80% or more of its changes; at least 300 lines and 2% of source lines), and those modules hold less than 50% of source lines. | Not graded under the AI-assisted delivery reading. |
| Whole modules have effectively one author | D | Single-author modules hold at least 50% of source lines. | Not graded under the AI-assisted delivery reading. |
| Operating knowledge is documented | A | Entry points, architecture, decision records and runbooks are all found. | Heuristic. Only under the AI-assisted delivery reading. |
| Operating knowledge is documented | B | Three of those four kinds of document are found. | Heuristic. Only under the AI-assisted delivery reading. |
| Operating knowledge has documentation gaps | C | Two of the four kinds are found. | Heuristic. Only under the AI-assisted delivery reading. |
| Operating knowledge has documentation gaps | D | One or none of the four kinds is found. | Heuristic. Only under the AI-assisted delivery reading. |
| Documentation changes alongside code | A | At least 25% of recent source-changing commits also change documentation. | Heuristic. Only under the AI-assisted delivery reading. |
| Documentation changes alongside code | B | The share is at least 10%. | Heuristic. Only under the AI-assisted delivery reading. |
| Documentation rarely changes with the code | C | The share is below 10%. | Heuristic. Only under the AI-assisted delivery reading. |
| The agents' operating rules are written down and current | A | Agent instruction files exist and changed within 90 days of the latest commit. | Heuristic. Only under the AI-assisted delivery reading. |
| The agents' operating rules are written down | B | Agent instruction files exist, but the history read does not show the age of all of them. | Heuristic. Only under the AI-assisted delivery reading. |
| The agents' operating rules may be out of date | C | The least recently updated ones changed more than 90 days before the latest commit. | Heuristic. Only under the AI-assisted delivery reading. |
| Some repositories have no written agent rules | C | At least one scanned repository has agent instruction files and one has none. | Heuristic. Only under the AI-assisted delivery reading. |
| The agents' operating rules are not written down | D | No agent instruction file is found at a repository root. | Heuristic. Only under the AI-assisted delivery reading. |
| Changes trace back to an issue or pull request | A | At least 80% of recent commits reference an issue or pull request, directly or through their merge. | Heuristic. Only under the AI-assisted delivery reading. |
| Changes trace back to an issue or pull request | B | The share is at least 50%. | Heuristic. Only under the AI-assisted delivery reading. |
| Many changes cannot be traced to an issue or pull request | C | The share is at least 20%. | Heuristic. Only under the AI-assisted delivery reading. |
| Many changes cannot be traced to an issue or pull request | D | The share is below 20%. | Heuristic. Only under the AI-assisted delivery reading. |
| Several people can operate the system | A | At least 3 accounts not marked as bots approved or merged pull requests. | Heuristic. Only under the AI-assisted delivery reading. |
| Several people can operate the system | B | More than one, and fewer than that. | Heuristic. Only under the AI-assisted delivery reading. |
| One person operates the system | D | Exactly one such account, with the merging account known for at least 5 pull requests. | Heuristic. Only under the AI-assisted delivery reading. |
| No human operator is visible | D | Only accounts marked as bots approved or merged. | Heuristic. Only under the AI-assisted delivery reading. |

## How grades roll up

Each signal has a level from 1 (F) to 5 (A). An area takes the level of its worst signal. If the area has at least 3 graded signals and at least 60% of them are level 4 or 5, it earns one level above its worst signal, up to A. An area with no graded signal shows `?` and is left out, never assumed healthy.

The overall grade is the average level of the graded areas, rounded to the nearest level and held to at most 2 levels above the weakest graded area.

| Area | Metric rubrics that feed it | Derived signals that feed it |
|---|---|---|
| Security | `security.source_patterns`, `security.secret_files`, `security.exposed_secrets`, `security.cryptography`, `infrastructure.configuration` | Free GitHub security features are on; GitHub security features are off; No open high-severity security alerts; Open critical or high-severity security alerts; Some free GitHub security features are off |
| Testing | `testing.coverage_evidence` | Code changes rarely come with tests; Failing tests do not fail the pipeline; Published tests pass in successful pipeline runs; Tests accompany only some changes; Tests change alongside code |
| Code health | `maintainability.branching`, `maintainability.function_length`, `maintainability.nesting`, `frontend.accessibility` | Complex files are also the most frequently changed |
| Architecture | `data.type_review` | Files in separate modules always change together; Module dependencies flow one way; Modules depend on each other in a cycle |
| Delivery process | `delivery.ci_evidence` | Broken default-branch builds stay broken; Changes are independently reviewed; Changes are reverted unusually often; Changes merge without independent review; Code review is inconsistent; Default branches can be changed without a required build or review; Deployment approvals hold releases for days; Every default branch requires a build and a reviewer; Every enabled pipeline has run recently; Issues are tracked and closed promptly; Merge gates on default branches are incomplete; Merged pull requests passed their checks; Most default branches require a build and a reviewer; No visible review flow in Git history; Pipelines do not run for every repository with code; Pipelines run for every repository with code; Pull requests are often very large; Pull requests merge with open review concerns; Pull requests merge without passing checks; Reviewed changes merge quickly; Some branches live for weeks before merging; Some enabled pipelines no longer run; Stale unmerged branches are accumulating; The default branch often fails its pipeline; The default branch stays green; The issue backlog is going stale; Work is integrated in small, short-lived branches |
| Team & knowledge | none | Changes trace back to an issue or pull request; Documentation changes alongside code; Documentation rarely changes with the code; Knowledge is concentrated in two people; Many changes cannot be traced to an issue or pull request; Most of the code was written by people who are no longer active; No human operator is visible; One person carries most of the work; One person operates the system; Operating knowledge has documentation gaps; Operating knowledge is documented; Several people can operate the system; Some repositories have no written agent rules; The agents' operating rules are not written down; The agents' operating rules are written down; The agents' operating rules are written down and current; The agents' operating rules may be out of date; Whole modules have effectively one author; Work is spread across several contributors |
| Dependencies | `dependencies.known_advisories`, `dependencies.license_visibility` | none |
| Documentation | `documentation.entry_points` | none |
