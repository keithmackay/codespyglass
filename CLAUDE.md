# CodeSpyglass contributor guidance

To *run* an assessment for a user, follow [AGENT_GUIDE.md](AGENT_GUIDE.md) instead. This file is for changing the codebase.

Follow [AGENTS.md](AGENTS.md) for repository-specific instructions and progress-tracking requirements. The files in `docs/plans/` define implementation scope and acceptance criteria.

## Working sequence

1. Read `docs/plans/PHASES_SUMMARY.md` and identify the next open task.
2. Read the corresponding section in `docs/plans/IMPLEMENTATION_PLAN.md`.
3. Preserve the local-only default. Never execute scanned-project code or make network requests without an explicit user-selected feature.
4. Keep findings evidence-based and distinguish measured facts, heuristics, and unavailable data.
5. Add focused regression coverage for implemented behaviors, especially privacy, malformed inputs, and partial/failure states.
6. Run the documented checks before completing a phase task.
7. Update `PHASES_SUMMARY.md` when a task's status changes. Update the implementation plan too if scope or sequencing changes.

## Data handling

Do not copy scanned source text, credentials, or raw developer identities into ordinary report artifacts. Keep online lookups and hosted integrations opt-in, and record their data-transfer behavior in the user-facing documentation.

## Code style

Prefer small, typed, standard-library implementations where they are reliable. Keep platform-specific behavior behind small functions, use argument arrays for subprocesses, apply timeouts, and sanitize errors before including them in reports.

## Automated Testing & Issue Management

This section configures the autocoder swarm's `/fix` command for this repository. The four `###` headings and their fences are parsed; keep them as they are.

### Regression Test Suite
```bash
uv run --extra dev python -m pytest -q && uv run --extra dev ruff check . && uv run --extra dev ruff format --check .
```

### Build Verification
```bash
uv run --extra dev mypy src && uv run --extra dev python -m codescan packs validate
```

### Merge Mode
```
pr
```
Options: `merge` (auto-merge to the integration branch and push) or `pr` (push the feature branch and open a pull request, then stop). This repository reviews every change as a pull request.

### Integration Branch
```
main
```
