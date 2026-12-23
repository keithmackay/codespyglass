# Critical-match action plans

When a scan contains at least one critical advisory match, CodeSpyglass automatically
writes **remediation.html** beside the assessment and links it from HTML and
Markdown. The page groups work by app/project and includes the credential
candidates from the same scan. Original advisory severity and evidence stay intact.

Credential candidates come from the built-in secret scan (working tree and Git
history), rated as the assessment rates them: each live-looking candidate is its
own **Act now** item, and the candidates marked test, example or placeholder are
grouped into one **Schedule** item. When the optional gitleaks run is present, its
matches are added; a gitleaks match at a location the built-in scan already lists
is counted on that item, not added again. The page header shows the split, and
says **Not scanned** rather than 0 when the built-in secret scan did not run.
`remediation_plan.summary` records `credential_candidates` (the complete total, even
when the secret scan's row list is capped), `credential_live_looking`,
`credential_test_example_or_placeholder`, `credential_unrated` (gitleaks-only
matches) and `credential_scan` (`completed` or `not_run`). Credential values and
fingerprints are never copied into the plan.

The automatic page is a review queue. It does not silently infer production
exposure, dismiss development dependencies, validate credentials or run target
code. Until explicit conclusions are attached, it says **Review needed**.
A reviewed page distinguishes conditional exposure, likely false matches and
repeated copies, with source locations, primary references, actions and checks.

When the scan's `dependency_usage` block is available, each critical advisory item
also says whether the package is a direct or transitive dependency (and whether it
is reachable only through development dependencies), names the direct dependency to
upgrade with one shortest path, and lists the files that import the package (and
the introducing direct dependency) to retest. These are stored in the item's
optional `dependency_usage` field and as extra `source_evidence` entries; the
contract stays 1.0 because the additions are optional and review overlays are
unchanged. An import shows use, not that the vulnerable code is called; see
[DEPENDENCIES.md](DEPENDENCIES.md#which-files-use-each-vulnerable-package-used-by).

## JSON contract 1.0

Critical scans add `remediation_plan_contract_version: "1.0"` and
`remediation_plan` to `results.json`. Scans without critical matches omit these
fields. A forced replacement scan also removes a stale action-plan page when no
critical matches remain.

The plan contains its scan ID, scan/review dates, method, review status, original
match counts, stable finding IDs, project assignments, per-finding conclusions,
source locations, references, reported patch versions, separately reviewed upgrade
guidance, and the app-level work plan. Identical credential locations are grouped
while their original match count is preserved; this grouping does not assert that
the underlying values are identical. No credential values or value fingerprints
belong in this contract.

`build_remediation_plan(payload)` creates the conservative plan from normalized
scan data. `apply_remediation_review(plan, review)` validates a sanitized review
for that same scan. An overlay cannot rewrite original IDs, evidence, severity or
counts. Known nested fields have strict types; unknown fields are dropped,
repository paths must be relative and references must be plain HTTPS links.
Free text still needs publication review: schema validation is not secret detection.

A review lists finding IDs and explicit conclusions, confidence, rationale,
projects, actions, acceptance checks and supporting references. It records a
timezone-aware review date and method. ID-only or undated input cannot claim a completed
review. Partial coverage stays partial. Re-render both pages and the complete JSON
from the same reviewed payload; keep scan timestamps and raw findings unchanged.

## Review and sharing workflow

1. Verify the affected package/version and patch branch against primary publisher
   sources. A scanner's fix list can span different packages or release branches.
2. Trace the lockfile and owning dependency to each app. Distinguish production,
   test, build and release use. Development-only is context, not a false positive.
3. Check the advisory's required conditions against repository configuration.
   Label deployed use, listener exposure and actual exploitation unknown unless
   independently verified.
4. Review credential candidates privately. Separate placeholders/key IDs from
   credential-shaped values, repeated copies and historical comments. Never test
   a credential or place its value, hash, source excerpt or private identity in
   the report. Provider checks and rotation require authorized service owners.
5. Put credential containment before source cleanup. Identify the configuration
   provider actually used by clients; a separate file-only loader may ignore
   environment overrides on the main application builder.
6. Give each app a concrete action order and a definition of done. Keep unchanged
   scanner records available even when a reviewed match is conditional or false.
7. Check assessment, action and evidence pages, JSON equality, links and sensitive
   values before copying the bundle. Include `report.html`, `evidence.html`,
   `remediation.html`, `results.json` and the linked `files.csv`; exclude private
   decoders and diagnostic logs.

For Ainstein, the reviewed 2026-12-03 scan confirms all 11 affected-version matches;
none was an incorrect version match. Ten concern development/build/test tooling.
The nine credential alerts represent three distinct credential-shaped values
(two active settings and one historical comment), each repeated in Debug/Release.
Validity and deployment were not tested. The app-level page records the detailed
context and provider/publisher references; it does not claim a production breach.
