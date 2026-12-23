"""Detect descriptive observability and standards evidence without asserting effectiveness."""

from __future__ import annotations

import ast
from pathlib import Path

from codespyglass.analyzers.dependencies import Dependency, team_dependencies
from codespyglass.discovery import discover_files
from codespyglass.file_classification import not_graded_suffix, team_code_entries
from codespyglass.models import AnalyzerState, Evidence, Finding
from codespyglass.python_ast import parse_python

MAX_SOURCE_BYTES = 10 * 1024 * 1024
LOG_METHODS = {"debug", "info", "warning", "error", "exception", "critical", "log"}
TRACE_MODULES = {"opentelemetry", "sentry_sdk", "ddtrace", "elasticapm", "newrelic"}
USAGE_MODULES = {"posthog", "mixpanel", "analytics"}
AUDIT_CALL_NAMES = {
    "audit_event",
    "record_audit_event",
    "write_audit_event",
    "emit_audit_event",
    "log_audit_event",
    "audit_log",
    "record_audit_log",
    "write_audit_log",
    "emit_audit_log",
    "log_audit",
}
STANDARD_FILENAMES = {
    "openapi.yaml": "OpenAPI",
    "openapi.yml": "OpenAPI",
    "openapi.json": "OpenAPI",
    "swagger.yaml": "OpenAPI/Swagger",
    "swagger.yml": "OpenAPI/Swagger",
    "asyncapi.yaml": "AsyncAPI",
    "asyncapi.yml": "AsyncAPI",
    "asyncapi.json": "AsyncAPI",
    "oauth.yaml": "OAuth 2.0 configuration artifact",
    "oauth.yml": "OAuth 2.0 configuration artifact",
    "oauth2.yaml": "OAuth 2.0 configuration artifact",
    "oauth2.yml": "OAuth 2.0 configuration artifact",
    "oauth2.json": "OAuth 2.0 configuration artifact",
    "oidc.yaml": "OpenID Connect configuration artifact",
    "oidc.yml": "OpenID Connect configuration artifact",
    "oidc.json": "OpenID Connect configuration artifact",
    "openid-configuration.json": "OpenID Connect discovery metadata",
    "saml-metadata.xml": "SAML metadata artifact",
    "saml2-metadata.xml": "SAML 2.0 metadata artifact",
    "idp-metadata.xml": "SAML identity-provider metadata artifact",
    "sp-metadata.xml": "SAML service-provider metadata artifact",
    "saml-settings.json": "SAML configuration artifact",
    "saml_settings.json": "SAML configuration artifact",
    "saml-config.yaml": "SAML configuration artifact",
    "saml-config.yml": "SAML configuration artifact",
}


def _call_name(
    node: ast.Call, modules: dict[str, str], imported: dict[str, tuple[str, str]]
) -> str | None:
    function = node.func
    if isinstance(function, ast.Name):
        if function.id in imported:
            module, name = imported[function.id]
            return f"{module}.{name}"
        return function.id
    if isinstance(function, ast.Attribute) and isinstance(function.value, ast.Name):
        module_name = modules.get(function.value.id)
        return f"{module_name}.{function.attr}" if module_name else None
    return None


def _import_context(
    tree: ast.AST,
) -> tuple[dict[str, str], dict[str, tuple[str, str]], set[str]]:
    modules: dict[str, str] = {}
    imported: dict[str, tuple[str, str]] = {}
    known_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                if root in TRACE_MODULES | USAGE_MODULES | {"logging"}:
                    modules[alias.asname or root] = alias.name if alias.asname else root
                    known_modules.add(root)
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".", 1)[0]
            if root in TRACE_MODULES | USAGE_MODULES | {"logging"}:
                known_modules.add(root)
                for alias in node.names:
                    imported[alias.asname or alias.name] = (node.module, alias.name)
    return modules, imported, known_modules


def _target_names(target: ast.expr) -> set[str]:
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, (ast.Tuple, ast.List)):
        return set().union(*(_target_names(item) for item in target.elts))
    return set()


def _python_call_evidence(path: str, source: str) -> tuple[list[Evidence], bool]:
    try:
        tree = parse_python(source, path)
    except (SyntaxError, ValueError, RecursionError):
        return [], True
    modules, imported, known_modules = _import_context(tree)
    logger_names = {"logger", "log", "LOGGER", "LOG"}
    tracer_names: set[str] = set()
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            name = _call_name(node.value, modules, imported)
            if name in {"logging.getLogger", "logging.get_logger"}:
                for target in node.targets:
                    logger_names.update(_target_names(target))
            if name == "opentelemetry.trace.get_tracer":
                for target in node.targets:
                    tracer_names.update(_target_names(target))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.value, ast.Call):
            name = _call_name(node.value, modules, imported)
            if name == "logging.getLogger":
                logger_names.update(_target_names(node.target))
            if name == "opentelemetry.trace.get_tracer":
                tracer_names.update(_target_names(node.target))

    evidence: list[Evidence] = []
    for call in calls:
        name = _call_name(call, modules, imported)
        method_name: str | None = None
        receiver_name: str | None = None
        if isinstance(call.func, ast.Attribute):
            method_name = call.func.attr
            if isinstance(call.func.value, ast.Name):
                receiver_name = call.func.value.id
        kind: str | None = None
        api: str | None = None
        if "logging" in known_modules:
            if name in {f"logging.{method}" for method in LOG_METHODS}:
                kind, api = "logging_call", name
            elif name in {
                "logging.basicConfig",
                "logging.config.dictConfig",
                "logging.config.fileConfig",
            }:
                kind, api = "logging_configuration_call", name
            elif method_name in LOG_METHODS and receiver_name in logger_names:
                kind, api = "logging_call", f"logger.{method_name}"
        if not kind and known_modules.intersection(TRACE_MODULES):
            if name and (
                name.endswith(".get_tracer")
                or name in {"sentry_sdk.start_transaction", "sentry_sdk.start_span"}
            ):
                kind, api = "tracing_call", name
            elif method_name in {"start_as_current_span", "start_span", "trace"} and (
                receiver_name in tracer_names or "ddtrace" in known_modules
            ):
                kind, api = "tracing_call", f"tracer.{method_name}"
        if (
            not kind
            and known_modules.intersection(USAGE_MODULES)
            and name
            and any(
                name.startswith(f"{module}.")
                and name.rsplit(".", 1)[-1] in {"capture", "track", "identify"}
                for module in USAGE_MODULES
            )
        ):
            kind, api = "usage_tracking_call", name
        call_label = name
        if call_label is None and isinstance(call.func, (ast.Name, ast.Attribute)):
            call_label = call.func.id if isinstance(call.func, ast.Name) else call.func.attr
        if not kind and call_label and call_label.rsplit(".", 1)[-1] in AUDIT_CALL_NAMES:
            kind, api = "audit_event_call_candidate", call_label
        if kind and api:
            evidence.append(Evidence(kind=kind, path=path, detail=f"line {call.lineno}: {api}"))
    return evidence, False


def analyze_observability_standards(
    root: Path,
    dependencies: list[Dependency],
    excludes: tuple[str, ...] = (),
    exclude_paths: tuple[Path, ...] = (),
) -> tuple[list[Finding], AnalyzerState, str]:
    dependencies, dependencies_left_out = team_dependencies(dependencies)
    observability: list[Evidence] = []
    standards: list[Evidence] = []
    dependency_categories = {
        "structlog": "logging_dependency",
        "loguru": "logging_dependency",
        "python-json-logger": "logging_dependency",
        "opentelemetry-api": "tracing_dependency",
        "opentelemetry-sdk": "tracing_dependency",
        "ddtrace": "tracing_dependency",
        "elastic-apm": "tracing_dependency",
        "sentry-sdk": "monitoring_dependency",
        "newrelic": "monitoring_dependency",
        "posthog": "usage_tracking_dependency",
        "mixpanel": "usage_tracking_dependency",
        "analytics-python": "usage_tracking_dependency",
    }
    standard_dependencies = {
        "opentelemetry-api": "OpenTelemetry",
        "opentelemetry-sdk": "OpenTelemetry",
        "protobuf": "Protocol Buffers",
        "grpcio": "gRPC",
        "authlib": "OAuth 2.0 / OpenID Connect",
        "oauthlib": "OAuth 2.0",
        "requests-oauthlib": "OAuth 2.0",
        "openid-client": "OpenID Connect",
        "oidc-client-ts": "OpenID Connect",
        "python3-saml": "SAML 2.0",
        "pysaml2": "SAML 2.0",
        "djangosaml2": "SAML 2.0",
        "passport-saml": "SAML 2.0",
        "samlify": "SAML 2.0",
        "spring-security-saml2-service-provider": "SAML 2.0",
        "sustainsys.saml2": "SAML 2.0",
        "itfoxtec.identity.saml2": "SAML 2.0",
    }
    for dependency in dependencies:
        normalized = dependency.name.casefold()
        if normalized in dependency_categories:
            observability.append(
                Evidence(
                    kind=dependency_categories[normalized],
                    path=dependency.source_path,
                    detail=f"declared package: {dependency.name} ({dependency.version})",
                )
            )
        standard = standard_dependencies.get(normalized)
        if standard:
            standards.append(
                Evidence(
                    kind="standard_dependency",
                    path=dependency.source_path,
                    detail=f"declared package: {dependency.name}; related standard: {standard}",
                )
            )

    parse_errors: list[str] = []
    source_count = 0
    # Generated and vendored files are not the team's code; they are counted, not graded.
    team_files, files_left_out = team_code_entries(
        discover_files(root, excludes=excludes, include_hidden=True, exclude_paths=exclude_paths)
    )
    for entry in team_files:
        name = entry.path.name.casefold()
        relative = entry.relative_path.casefold()
        if name in {"logging.conf", "logging.yaml", "logging.yml", "logging.json"}:
            observability.append(
                Evidence(kind="logging_configuration_artifact", path=entry.relative_path)
            )
        if any(marker in relative for marker in ("opentelemetry-collector", "otel-collector")):
            observability.append(
                Evidence(kind="tracing_configuration_artifact", path=entry.relative_path)
            )
        standard = STANDARD_FILENAMES.get(name)
        if relative == ".well-known/openid-configuration" or relative.endswith(
            "/.well-known/openid-configuration"
        ):
            standard = "OpenID Connect discovery metadata"
        if standard:
            standards.append(
                Evidence(
                    kind="standard_artifact",
                    path=entry.relative_path,
                    detail=f"filename convention: {standard}",
                )
            )
        if entry.path.suffix.casefold() in {".proto", ".xsd", ".wsdl", ".avsc"}:
            format_name = {
                ".proto": "Protocol Buffers",
                ".xsd": "XML Schema",
                ".wsdl": "WSDL",
                ".avsc": "Avro schema",
            }[entry.path.suffix.casefold()]
            standards.append(
                Evidence(
                    kind="standard_artifact",
                    path=entry.relative_path,
                    detail=f"schema/protocol artifact: {format_name}",
                )
            )
        if entry.path.suffix.casefold() == ".py":
            source_count += 1
            try:
                if entry.path.stat().st_size > MAX_SOURCE_BYTES:
                    parse_errors.append(entry.relative_path)
                    continue
                source = entry.path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                parse_errors.append(entry.relative_path)
                continue
            call_evidence, parse_error = _python_call_evidence(entry.relative_path, source)
            observability.extend(call_evidence)
            if parse_error:
                parse_errors.append(entry.relative_path)

    findings: list[Finding] = []
    if observability:
        findings.append(
            Finding(
                id="OBSERVABILITY-EVIDENCE-001",
                category="observability",
                title="Observability-related evidence detected",
                summary=f"Detected {len(observability)} dependency, configuration-artifact, or Python call-site evidence item(s).",
                evidence=observability,
                limitations=[
                    "Dependency and configuration presence do not prove that instrumentation is active, complete, safe, or effective in production.",
                    "Python call-site detection covers a limited set of APIs and does not establish emitted events, data quality, retention, or consent.",
                    "Audit-event call candidates are detected by explicit function-name conventions only; their semantics and completeness are unverified.",
                    "Other source languages and unrecognized providers/APIs are unsupported; parse/read failures reduce Python call-site coverage.",
                ],
            )
        )
    if standards:
        findings.append(
            Finding(
                id="STANDARDS-EVIDENCE-001",
                category="standards_evidence",
                title="Standards or protocol artifacts detected",
                summary=f"Detected {len(standards)} dependency or filename/schema artifact evidence item(s).",
                evidence=standards,
                limitations=[
                    "A related dependency or schema filename does not establish that a standard is implemented, validated, current, or conformant.",
                    "Artifact discovery is name/extension based; unsupported conventions and call-site validation are not assessed.",
                ],
            )
        )
    if parse_errors:
        findings.append(
            Finding(
                id="OBSERVABILITY-PY-PARSE-001",
                category="observability",
                title="Some Python files could not be checked for observability call sites",
                summary=f"{len(parse_errors)} Python source file(s) were skipped because they were unreadable, oversized, or invalid syntax.",
                evidence=[
                    Evidence(kind="unparsed_source_file", path=path) for path in parse_errors
                ],
                limitations=["Python source call-site coverage is partial for the listed files."],
            )
        )
    state: AnalyzerState = "partial" if parse_errors else "completed"
    return (
        findings,
        state,
        (
            f"Inspected {len(dependencies)} dependency record(s), {source_count} Python source file(s), and repository artifact names; "
            f"found {len(observability)} observability and {len(standards)} standards evidence item(s); "
            f"{len(parse_errors)} Python file(s) could not be parsed or read."
        )
        + not_graded_suffix(
            (files_left_out, "file(s)"), (dependencies_left_out, "dependency record(s)")
        ),
    )
