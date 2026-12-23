"""GitHub token permissions CodeSpyglass reads with `--hosted github` (all read-only).

Fine-grained permission names and classic scopes follow docs.github.com ("Permissions required
for fine-grained personal access tokens", the REST endpoint pages and "Scopes for OAuth apps"),
checked on 2026-12-17 against a live classic `gh` token's `X-Accepted-OAuth-Scopes` headers.
The signed-in GitHub CLI's default token (scopes `repo`, `read:org`, `gist`) covers every row
except Projects.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class GitHubPermission:
    """One GitHub permission CodeSpyglass may use."""

    label: str  # fine-grained personal access token permission
    classic: str  # classic token scope (public repositories need none unless noted)
    required: bool
    learns: str
    collected: bool
    recommended: bool = False
    needs: str = ""

    @property
    def tier(self) -> str:
        if self.required:
            return "Required"
        return "Recommended optional" if self.recommended else "Optional"


GITHUB_PERMISSIONS: tuple[GitHubPermission, ...] = (
    GitHubPermission(
        "Metadata (Read)",
        "`repo` for private repositories",
        True,
        "repository settings and default branch, active ruleset rules on the default branch, "
        "the community profile and whether a CODEOWNERS file exists",
        True,
    ),
    GitHubPermission(
        "Pull requests (Read)",
        "`repo` for private repositories",
        True,
        "pull-request flow, and for merged pull requests their reviews and review threads "
        "(accounts compared in memory only)",
        True,
    ),
    GitHubPermission(
        "Issues (Read)",
        "`repo` for private repositories",
        True,
        "issue flow, reopen and first-response times, project membership and milestones",
        True,
    ),
    GitHubPermission(
        "Actions (Read)",
        "`repo` for private repositories",
        False,
        "which workflows ran in 30, 90 and 365 days, default-branch failed share and recovery, "
        "queue and run times, environments and runs waiting for approval, artifact names "
        "matched for test reports",
        True,
        recommended=True,
    ),
    GitHubPermission(
        "Checks (Read) and Commit statuses (Read)",
        "`repo` for private repositories",
        False,
        "whether each merged pull request had passing checks before the merge, and test-like "
        "checks on default-branch commits (names matched in memory, never stored)",
        True,
        recommended=True,
    ),
    GitHubPermission(
        "Contents (Read)",
        "`repo` for private repositories",
        False,
        "published releases and default-branch commit history for the checks above",
        True,
        recommended=True,
    ),
    GitHubPermission(
        "Dependabot alerts (Read)",
        "`repo` or `security_events` (`public_repo` for public repositories)",
        False,
        "whether Dependabot alerts are on, and open alert counts by severity and age",
        True,
        recommended=True,
    ),
    GitHubPermission(
        "Code scanning alerts (Read)",
        "`repo` or `security_events` (`public_repo` for public repositories)",
        False,
        "whether code scanning is set up, and open alert counts by severity and age",
        True,
        needs="free on public repositories; private ones need GitHub Code Security",
    ),
    GitHubPermission(
        "Secret scanning alerts (Read)",
        "`repo` or `security_events`",
        False,
        "whether secret scanning is on, the open alert count and the path and line of each open alert (never the secret)",
        True,
        needs="repository admin or security manager; private repositories need GitHub Secret "
        "Protection",
    ),
    GitHubPermission(
        "Deployments (Read)",
        "`repo` or `repo_deployment`",
        False,
        "deployment records per day and environment count, as a cadence estimate",
        True,
    ),
    GitHubPermission(
        "Administration (Read)",
        "`repo` plus the repository admin role",
        False,
        "classic branch-protection details (admin bypass, required reviews), log retention, "
        "push protection and Dependabot security updates settings",
        True,
        needs="repository admin; without it CodeSpyglass still reads rulesets and required checks",
    ),
    GitHubPermission(
        "Projects (Read)",
        "`read:project` (add with `gh auth refresh -s read:project`)",
        False,
        "linked project boards: item counts by status group and type, items without a status, oldest "
        "not-done item, done items in 90 days, stale not-done items, open issues on a board",
        True,
        needs="not in the GitHub CLI's default scopes (verified live 2026-12-17 on a classic token "
        "with `read:project`, user-owned project); fine-grained tokens list Projects for "
        "organizations only, so user-owned projects need a classic token",
    ),
)

NOT_NEEDED_NOTE = (
    "Never needed: any write permission, `workflow`, `admin:org`, `delete_repo` or "
    "`write:discussion`. CodeSpyglass sends GET requests and read-only GraphQL queries only."
)


def github_permission_table() -> str:
    """The Markdown table embedded in the README and docs/EXECUTIVE_BRIEF.md (tests keep both in sync)."""
    rows = [
        "| Permission (fine-grained token) | Classic token scope | Tier | What CodeSpyglass learns | Needs | Used by CodeSpyglass today |",
        "|---|---|---|---|---|---|",
    ]
    order = {"Required": 0, "Recommended optional": 1, "Optional": 2}
    rows.extend(
        f"| **{item.label}** | {item.classic} | {item.tier} | {item.learns} "
        f"| {item.needs or 'none noted'} | {'yes' if item.collected else 'no'} |"
        for item in sorted(GITHUB_PERMISSIONS, key=lambda entry: order[entry.tier])
    )
    return "\n".join(rows)
