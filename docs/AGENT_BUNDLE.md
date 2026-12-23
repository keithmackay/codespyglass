# Agent interpretation bundle

`codespyglass agent-bundle` creates a separate, selective, size-bounded JSON artifact from a CodeSpyglass `results.json`. It performs no network calls and does not invoke an AI tool. Use it instead of handing an assistant `report.md`, `findings.md` or `results.json`: on a large repository those run to megabytes (a 33,000-file repository produced a 414 MB `results.json`), far beyond an assistant's context.

```shell
codespyglass agent-bundle scan-output/results.json --output scan-output/agent-bundle.json
codespyglass agent-bundle scan-output/results.json --output review/selected.json --section findings --section analyzers --finding-id QUALITY-COMPLEXITY-001
codespyglass agent-bundle scan-output/results.json --output review/small.json --max-bytes 150000 --max-examples 5
```

## Sections

By default the bundle includes every section. Repeat `--section` to include only the named ones; `--section findings` alone produces the findings-only bundle earlier versions made by default.

| Section | Contents | Complete data in `results.json` |
|---|---|---|
| `brief` | The executive brief: overall grade and basis, area scorecard, strengths, risks, ranked fix list (each action's examples bounded), how the team works, and what was not measured. `available: false` with a reason when the scan produced no brief. | `insights.brief` |
| `priorities` | Each priority assessment in report order (most urgent level first): metric id, title, level and its label, summary, first action, next target, coverage, confidence, evidence references and the first examples. The five-level criteria text is left out. | `priority_assessments` (criteria under `priority_assessments[].criteria`) |
| `findings` | Each finding with every field except the full evidence list: id, category, title, summary, severity, confidence, limitations, the first examples (`evidence`), `evidence_total` and `evidence_omitted`. Repeat `--finding-id` to select findings. | `findings[] \| select(.id == ID) \| .evidence` |
| `vulnerabilities` | Advisory matches grouped by ecosystem, package and version: highest severity, counts by severity, the union of fixed versions, source manifests, `origin` (for example first-party or vendored) when the scan recorded one, and the advisories (id, severity, CVE ids, fixed versions, `fix_status`, `fixed_version`, `bump_kind`, `direct`, summary) with `advisories_omitted`. `ready_to_apply` lists the Ready to apply rows, limited like the groups, with `ready_to_apply_omitted`. Groups are ranked by highest severity, then advisory count, then package name; `groups_omitted` counts groups left out. Totals by severity cover every match. | `vulnerabilities`, `dependency_usage` |
| `dependencies` | Record and distinct-package counts by ecosystem and version kind, and a licence summary: declared and registry record counts, the registry lookup status, packages with and without licence evidence, coverage share, allowlist violations and the most common licence identifiers. No per-package rows. | `dependencies`, `declared_package_licenses`, `package_licenses` |
| `scope` | The scan scope (profile, excludes, default ignored folders, hidden-file rule, excluded output paths and any declared vendored folders the scan records), analyzer counts by status, every analyzer that did not complete with its message (`coverage_gaps`), and the number of files inventoried. | `scope`, `analyzers`, `insights.brief.unmeasured` |
| `analyzers` | Analyzer names, states and messages. | `analyzers` |

`full_data.paths` in the bundle repeats the right-hand column for the included sections, so an assistant knows which JSON paths to query (for example with `jq`) instead of loading the whole file.

## Size budget

`--max-bytes` (default 400,000) bounds the serialized bundle. `--max-examples` (default 20) sets how many examples each finding, priority, brief action and vulnerability package group keeps before any reduction. Examples are kept in the order the reports show them (the first records of each finding's evidence, which `report.md` and `report.html` also show first), and every list records how many examples it omitted; nothing is dropped silently.

When the bundle is larger than the budget, CodeSpyglass reduces the example limit in fixed steps (200, 100, 50, 20, 10, 5, 3, 1, 0, starting below the requested value) and then the number of vulnerability package groups (200, 100, 50, 20, 10, 5, 0) until it fits. The `budget` object records the limit, the requested and applied example counts, the group limit, each reduction made, and `within_budget`. Findings, priorities and summary counts are never dropped. If the bundle still does not fit, `within_budget` is `false`, the last reduction says so, and the command prints a warning; narrow it with `--section` or `--finding-id`, or raise `--max-bytes`. The budget must be at least 1,000 bytes.

## Version, redaction and limits

The bundle carries its own version (`bundle_version` `2.0`; `1.0` bundles were findings-and-analyzers only, with complete evidence lists), source scan identifiers and timestamps, included section names, declared redactions, the budget and the full-data pointers. `codespyglass agent-commentary` accepts bundles of either version.

The same redaction applies to every section. Absolute `path` fields are omitted; absolute paths in strings and email addresses are replaced. Pseudonymous `DEV-...` identifiers are redacted by default. `--include-developer-ids` explicitly retains those IDs, which are pseudonymous rather than raw names/emails. Finding IDs, metric IDs and advisory IDs remain unchanged for traceable discussion. Source inventory and per-dependency rows are excluded.

The operation rejects unknown finding IDs, unknown sections, malformed result JSON, an out-of-range budget and output/input path collisions. Existing output is protected unless `--force` is supplied. The bundle may still contain project-specific finding descriptions, relative filenames and package names, so review it before sharing with an external model or service. No bundle is uploaded automatically.

Use the separate [vendor-neutral interpretation instructions](AGENT_INSTRUCTIONS.md) with this bundle. CodeSpyglass does not insert instructions into the bundle or contact an AI provider.
