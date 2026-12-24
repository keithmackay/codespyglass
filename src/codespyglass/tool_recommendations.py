"""Build inert analyzer recommendations from filenames and extensions only."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from codespyglass.discovery import detect_language, discover_files
from codespyglass.file_classification import is_dockerfile_name


class RecommendationError(ValueError):
    """Raised when a recommendation plan cannot be built safely."""


def _safe_label(root: Path) -> str:
    label = re.sub(r"[^A-Za-z0-9._-]+", "-", root.name).strip("-._")
    return (label or "project")[:128]


def _asset_types(paths: list[str]) -> set[str]:
    assets: set[str] = set()
    for relative in paths:
        path = Path(relative)
        name = path.name.lower()
        suffix = path.suffix.lower()
        if suffix == ".py" or name in {
            "pyproject.toml",
            "requirements.txt",
            "poetry.lock",
            "uv.lock",
        }:
            assets.add("python")
        if suffix in {".ts", ".tsx"} or name == "tsconfig.json":
            assets.add("typescript")
        if suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"} or name in {
            "package.json",
            "package-lock.json",
            "pnpm-lock.yaml",
            "yarn.lock",
            "bun.lock",
            "tsconfig.json",
        }:
            assets.add("javascript-typescript")
        if name.endswith((".tf", ".tf.json")):
            assets.add("terraform")
        if is_dockerfile_name(name):
            assets.add("container-build")
        if name in {
            "docker-compose.yml",
            "docker-compose.yaml",
            "compose.yml",
            "compose.yaml",
        }:
            assets.add("container-build")
        if suffix in {".yaml", ".yml"} and any(
            token in name for token in ("deployment", "service", "ingress", "configmap", "pod")
        ):
            assets.add("kubernetes-yaml")
        if name in {"coverage.xml", "lcov.info", "clover.xml", "cobertura.xml"}:
            assets.add("coverage-artifact")
        if name in {"pytest.ini", "tox.ini", "conftest.py"}:
            assets.add("pytest-project")
        if name.startswith("vitest.config."):
            assets.add("vitest-project")
    return assets


def _recommendation(
    tool_id: str,
    purpose: str,
    reason: str,
    execution_class: str,
    asset_types: list[str],
    *,
    explicit: bool = False,
    executes_code: bool = False,
    network_default: str = "disabled",
    data_sent: list[str] | None = None,
    limitations: list[str] | None = None,
) -> dict[str, Any]:
    destinations_status = "not_required" if network_default == "disabled" else "not_checked"
    return {
        "tool_id": tool_id,
        "purpose": purpose,
        "selection_reason": reason,
        "execution_class": execution_class,
        "plan_status": "requires_explicit_opt_in" if explicit else "suggested",
        "scope": {"asset_types": asset_types, "path_patterns": []},
        "network": {
            "default": network_default,
            "destinations": [],
            "destinations_status": destinations_status,
            "data_sent": data_sent or [],
        },
        "executes_target_code": executes_code,
        "requires_explicit_opt_in": explicit,
        "availability": "not_checked",
        "version": None,
        "limitations": limitations or [],
    }


def create_recommendation_plan(
    target: Path,
    *,
    excludes: tuple[str, ...] = (),
    include_hidden: bool = False,
) -> dict[str, Any]:
    """Return an inert plan based on a local filename/extension inventory."""
    try:
        root = target.resolve(strict=True)
    except OSError as exc:
        raise RecommendationError("target path is unavailable") from exc
    if not root.is_dir():
        raise RecommendationError("target path must be a directory")

    try:
        files = discover_files(root, excludes=excludes, include_hidden=include_hidden)
    except OSError as exc:
        raise RecommendationError("target files could not be inventoried") from exc

    relative_paths = [item.relative_path for item in files]
    languages = sorted({detect_language(path) for path in relative_paths} - {"unknown"})
    assets = _asset_types(relative_paths)
    if files:
        assets.add("repository-files")
    if languages:
        assets.add("source")
    recommendations: list[dict[str, Any]] = []

    if files:
        recommendations.append(
            _recommendation(
                "gitleaks",
                "Search repository files for secret candidates.",
                "Files were discovered in the target.",
                "static_local",
                ["repository-files"],
                limitations=[
                    "Git-history scanning is not implied by this recommendation.",
                    "Redact secret values from all shareable output.",
                ],
            )
        )
    if languages:
        recommendations.append(
            _recommendation(
                "scc",
                "Cross-check CodeSpyglass's language and line-count inventory.",
                "Recognized source languages were found; count definitions may differ.",
                "static_local",
                ["source"],
                limitations=[
                    (
                        "Do not replace CodeSpyglass counts without reconciling "
                        "language and LOC definitions."
                    )
                ],
            )
        )
    if "python" in assets:
        recommendations.extend(
            [
                _recommendation(
                    "ruff",
                    "Review Python lint and style findings.",
                    "Python source or package metadata was found.",
                    "static_local",
                    ["python"],
                ),
                _recommendation(
                    "bandit",
                    "Identify Python security-pattern candidates.",
                    "Python source was found.",
                    "static_local",
                    ["python"],
                ),
                _recommendation(
                    "radon",
                    "Measure Python complexity and maintainability signals.",
                    "Python source was found.",
                    "static_local",
                    ["python"],
                    limitations=["Tool-specific thresholds are not universal quality scores."],
                ),
                _recommendation(
                    "pyright",
                    "Review Python type diagnostics.",
                    "Python source or package metadata was found.",
                    "static_local",
                    ["python"],
                    limitations=[
                        "Project configuration and import plugins require isolated handling."
                    ],
                ),
                _recommendation(
                    "pip-audit",
                    "Cross-check Python dependency advisories.",
                    "Python dependency metadata was found.",
                    "advisory_lookup",
                    ["python"],
                    explicit=True,
                    network_default="required",
                    data_sent=["dependency names and versions"],
                    limitations=[
                        "Overlaps existing OSV checks; preserve advisory-source attribution."
                    ],
                ),
            ]
        )
    if "javascript-typescript" in assets:
        recommendations.extend(
            [
                _recommendation(
                    "eslint",
                    "Review JavaScript/TypeScript lint findings.",
                    "JavaScript or TypeScript source/configuration was found.",
                    "static_local",
                    ["javascript-typescript"],
                    limitations=[
                        "Repository plugins/configuration may execute code and require isolation."
                    ],
                ),
                _recommendation(
                    "madge",
                    "Identify JavaScript/TypeScript dependency cycles.",
                    "JavaScript or TypeScript source was found.",
                    "static_local",
                    ["javascript-typescript"],
                ),
                _recommendation(
                    "npm-audit",
                    "Cross-check npm dependency advisories.",
                    "A JavaScript/TypeScript package manifest or lockfile was found.",
                    "advisory_lookup",
                    ["javascript-typescript"],
                    explicit=True,
                    network_default="required",
                    data_sent=["dependency names and versions"],
                    limitations=[
                        "Registry receives dependency metadata; overlap existing OSV results."
                    ],
                ),
            ]
        )
    if "typescript" in assets:
        recommendations.append(
            _recommendation(
                "tsc",
                "Review TypeScript compiler diagnostics without emitting files.",
                "TypeScript source or project configuration was found.",
                "static_local",
                ["typescript"],
            )
        )
    if "terraform" in assets:
        recommendations.append(
            _recommendation(
                "checkov",
                "Review infrastructure-as-code policy and misconfiguration candidates.",
                "Terraform files were found.",
                "static_local",
                ["terraform"],
            )
        )
    if "container-build" in assets:
        recommendations.append(
            _recommendation(
                "hadolint",
                "Review Dockerfile/container build instructions.",
                "Container build files were found.",
                "static_local",
                ["container-build"],
            )
        )
    if "kubernetes-yaml" in assets:
        recommendations.append(
            _recommendation(
                "kubeconform",
                "Check Kubernetes manifests against a declared schema version.",
                "Kubernetes-like YAML filenames were found.",
                "static_local",
                ["kubernetes-yaml"],
                limitations=[
                    (
                        "Schema acquisition must be local or separately allowlisted; "
                        "no live cluster is queried."
                    )
                ],
            )
        )
    if "coverage-artifact" in assets:
        recommendations.append(
            _recommendation(
                "coverage-review",
                "Review the existing coverage artifact without rerunning tests.",
                "A recognized coverage file was found.",
                "static_local",
                ["coverage-artifact"],
            )
        )
    if "pytest-project" in assets:
        recommendations.append(
            _recommendation(
                "pytest-cov",
                "Generate or refresh Python test coverage.",
                "pytest configuration or conftest.py was found.",
                "project_execution",
                ["pytest-project"],
                explicit=True,
                executes_code=True,
                limitations=[
                    (
                        "Runs target-controlled code; use a disposable isolated checkout, "
                        "no credentials, and no network by default."
                    )
                ],
            )
        )
    if "vitest-project" in assets:
        recommendations.append(
            _recommendation(
                "vitest",
                "Generate or refresh JavaScript/TypeScript test coverage.",
                "Vitest configuration was found.",
                "project_execution",
                ["vitest-project"],
                explicit=True,
                executes_code=True,
                limitations=[
                    (
                        "Runs target-controlled code; use a disposable isolated checkout, "
                        "no credentials, and no network by default."
                    )
                ],
            )
        )

    created_at = datetime.now(UTC)
    return {
        "schema_version": "1.0",
        "plan_id": f"recommendation-{created_at.strftime('%Y%m%dT%H%M%SZ')}",
        "created_at": created_at.isoformat(),
        "target": {"path_label": _safe_label(root), "revision": None},
        "discovery": {
            "file_count": len(files),
            "languages": languages,
            "assets": sorted(assets),
        },
        "recommendations": recommendations,
        "limitations": [
            (
                "Recommendations are filename/extension heuristics, not evidence that a tool ran "
                "or that the code is safe."
            ),
            (
                "Tool availability, versions, licenses, rule packs, network destinations, and "
                "data freshness were not checked."
            ),
            (
                "No installation, network access, repository configuration loading, or "
                "target-code execution occurred."
            ),
        ],
    }
