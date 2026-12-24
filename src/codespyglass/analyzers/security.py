"""Bounded, syntax-only Python security signals."""

from __future__ import annotations

import ast
from collections import defaultdict
from pathlib import Path

from codespyglass.discovery import discover_files
from codespyglass.file_classification import counts_as_team_code, not_graded_line
from codespyglass.models import AnalyzerState, Evidence, Finding
from codespyglass.python_ast import parse_python

MAX_SOURCE_BYTES = 10 * 1024 * 1024

_RULES = {
    "dynamic_execution": {
        "id": "SEC-PY-DYNAMIC-EXEC-001",
        "title": "Python dynamic code execution API detected",
        "severity": "medium",
        "confidence": "medium",
        "summary": "A call to eval() or exec() was detected in Python source.",
        "source": "https://docs.python.org/3/library/functions.html",
        "limit": "The analyzer does not determine whether the input is untrusted, whether the call is reachable, or whether the name is shadowed at runtime.",
    },
    "pickle": {
        "id": "SEC-PY-PICKLE-LOAD-001",
        "title": "Python pickle deserialization API detected",
        "severity": "medium",
        "confidence": "medium",
        "summary": "A call to pickle.load() or pickle.loads() was detected in Python source.",
        "source": "https://docs.python.org/3/library/pickle.html",
        "limit": "The analyzer does not determine the provenance or trust level of the serialized data, call reachability, or runtime behavior.",
    },
    "subprocess_shell": {
        "id": "SEC-PY-SUBPROCESS-SHELL-001",
        "title": "Python subprocess shell mode detected",
        "severity": "medium",
        "confidence": "medium",
        "summary": "A subprocess call sets shell=True in Python source.",
        "source": "https://docs.python.org/3/library/subprocess.html",
        "limit": "The analyzer does not trace command data or establish injection; safe use depends on how arguments are constructed and validated.",
    },
    "os_shell": {
        "id": "SEC-PY-OS-SHELL-001",
        "title": "Python os shell command API detected",
        "severity": "medium",
        "confidence": "medium",
        "summary": "A call to os.system() or os.popen() was detected.",
        "source": "https://docs.python.org/3/library/os.html#os.system",
        "limit": "The analyzer does not trace command construction, determine whether command data is controlled, or establish reachability or exploitability.",
    },
    "tempfile_mktemp": {
        "id": "SEC-PY-TEMPFILE-MKTEMP-001",
        "title": "Insecure temporary filename generation API detected",
        "severity": "medium",
        "confidence": "high",
        "summary": "A call to tempfile.mktemp() was detected.",
        "source": "https://docs.python.org/3/library/tempfile.html#tempfile.mktemp",
        "limit": "The analyzer does not establish whether the returned path is used in a security-sensitive way or whether compensating controls exist.",
    },
    "tls_verify_disabled": {
        "id": "SEC-PY-TLS-VERIFY-DISABLED-001",
        "title": "TLS certificate verification disabled in HTTP client call",
        "severity": "medium",
        "confidence": "high",
        "summary": "A recognized Requests or urllib3 call explicitly disables TLS certificate verification.",
        "source": "https://requests.readthedocs.io/en/stable/user/advanced/; https://urllib3.readthedocs.io/en/stable/user-guide.html#certificate-verification",
        "limit": "Only direct recognized calls with literal disabled values are checked; computed values, session configuration, other HTTP clients, and runtime overrides are not analyzed.",
    },
    "weak_hash": {
        "id": "SEC-PY-HASH-WEAK-001",
        "title": "Legacy MD5 or SHA-1 hash constructor detected",
        "severity": "medium",
        "confidence": "medium",
        "summary": "A hashlib MD5 or SHA-1 hash constructor was detected.",
        "source": "https://docs.python.org/3/library/hashlib.html",
        "limit": "MD5 and SHA-1 can be appropriate for non-security checksums; the analyzer cannot determine the security purpose. Calls with literal usedforsecurity=False are excluded.",
    },
    "unsafe_yaml": {
        "id": "SEC-PY-YAML-UNSAFE-LOAD-001",
        "title": "PyYAML load call uses an unsafe or unspecified loader",
        "severity": "medium",
        "confidence": "medium",
        "summary": "A yaml.load() call omits its loader or explicitly selects a known unsafe loader.",
        "source": "https://pyyaml.org/wiki/PyYAMLDocumentation",
        "limit": "The analyzer does not verify the imported package implementation, input provenance, call reachability, or custom loader behavior.",
    },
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


def _matches(
    rule: str,
    call: ast.Call,
    name: str | None,
    modules: dict[str, str],
    imported: dict[str, tuple[str, str]],
) -> bool:
    if rule == "dynamic_execution":
        return name in {"eval", "exec", "builtins.eval", "builtins.exec"}
    if rule == "pickle":
        return name in {"pickle.load", "pickle.loads"}
    if rule == "unsafe_yaml":
        return name == "yaml.load" and _has_unsafe_yaml_loader(call, modules, imported)
    if rule == "subprocess_shell":
        return name in {
            "subprocess.run",
            "subprocess.call",
            "subprocess.check_call",
            "subprocess.check_output",
            "subprocess.Popen",
        } and any(
            keyword.arg == "shell"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in call.keywords
        )
    if rule == "os_shell":
        return name in {"os.system", "os.popen"}
    if rule == "tempfile_mktemp":
        return name == "tempfile.mktemp"
    if rule == "tls_verify_disabled":
        if name and name.startswith("requests."):
            request_methods = {
                "requests.get",
                "requests.post",
                "requests.put",
                "requests.patch",
                "requests.delete",
                "requests.head",
                "requests.options",
                "requests.request",
            }
            return name in request_methods and any(
                keyword.arg == "verify"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is False
                for keyword in call.keywords
            )
        urllib3_methods = {
            "urllib3.PoolManager",
            "urllib3.ProxyManager",
            "urllib3.HTTPSConnectionPool",
        }
        if name in urllib3_methods:
            return any(
                keyword.arg == "cert_reqs"
                and (
                    (isinstance(keyword.value, ast.Constant) and keyword.value.value == "CERT_NONE")
                    or _resolved_name(keyword.value, modules, imported)
                    in {"CERT_NONE", "ssl.CERT_NONE"}
                )
                for keyword in call.keywords
            )
        return False
    if rule == "weak_hash":
        if name not in {"hashlib.md5", "hashlib.sha1", "hashlib.new"}:
            return False
        if any(
            keyword.arg == "usedforsecurity"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is False
            for keyword in call.keywords
        ):
            return False
        if name in {"hashlib.md5", "hashlib.sha1"}:
            return True
        return bool(
            call.args
            and isinstance(call.args[0], ast.Constant)
            and isinstance(call.args[0].value, str)
            and call.args[0].value.casefold() in {"md5", "sha1"}
        )
    return False


def _resolved_name(
    node: ast.expr, modules: dict[str, str], imported: dict[str, tuple[str, str]]
) -> str | None:
    if isinstance(node, ast.Name):
        if node.id in imported:
            module, imported_name = imported[node.id]
            return f"{module}.{imported_name}"
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        module_name = modules.get(node.value.id)
        return f"{module_name}.{node.attr}" if module_name else None
    return None


def _has_unsafe_yaml_loader(
    call: ast.Call, modules: dict[str, str], imported: dict[str, tuple[str, str]]
) -> bool:
    if any(keyword.arg is None for keyword in call.keywords):
        return False
    loader: ast.expr | None = call.args[1] if len(call.args) > 1 else None
    for keyword in call.keywords:
        if keyword.arg == "Loader":
            loader = keyword.value
            break
    if loader is None:
        return len(call.args) == 1
    # SafeLoader and application-defined loaders are left unflagged.
    resolved = _resolved_name(loader, modules, imported)
    return resolved in {
        "yaml.Loader",
        "yaml.UnsafeLoader",
        "yaml.CLoader",
        "yaml.CUnsafeLoader",
    }


def analyze_python_security(
    root: Path,
    excludes: tuple[str, ...] = (),
    exclude_paths: tuple[Path, ...] = (),
    include_hidden: bool = True,
) -> tuple[list[Finding], AnalyzerState, str]:
    """Detect selected risky Python API patterns without running scanned code."""
    python_files = [
        entry
        for entry in discover_files(
            root, excludes=excludes, include_hidden=include_hidden, exclude_paths=exclude_paths
        )
        if entry.path.suffix.lower() == ".py"
    ]
    # Generated and vendored Python is not the team's code and is not graded.
    source_files = [entry for entry in python_files if counts_as_team_code(entry.relative_path)]
    not_graded = (
        " " + not_graded_line(len(python_files) - len(source_files), "Python file(s)")
        if len(source_files) != len(python_files)
        else ""
    )
    if not source_files:
        return (
            [],
            "skipped",
            (
                "No Python source files detected for the legacy Python security check; "
                "multilingual security measurements are reported separately by the language packs."
            )
            + not_graded,
        )

    evidence_by_rule: dict[str, list[Evidence]] = defaultdict(list)
    parse_errors: list[str] = []
    for entry in source_files:
        try:
            if entry.path.stat().st_size > MAX_SOURCE_BYTES:
                parse_errors.append(entry.relative_path)
                continue
            source = entry.path.read_text(encoding="utf-8")
            tree = parse_python(source, entry.relative_path)
        except (OSError, UnicodeDecodeError, SyntaxError, ValueError, RecursionError):
            parse_errors.append(entry.relative_path)
            continue

        modules: dict[str, str] = {}
        imported: dict[str, tuple[str, str]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in {
                        "builtins",
                        "hashlib",
                        "os",
                        "pickle",
                        "requests",
                        "ssl",
                        "subprocess",
                        "tempfile",
                        "urllib3",
                        "yaml",
                    }:
                        modules[alias.asname or alias.name] = alias.name
            elif isinstance(node, ast.ImportFrom) and node.module in {
                "builtins",
                "hashlib",
                "os",
                "pickle",
                "requests",
                "ssl",
                "subprocess",
                "tempfile",
                "urllib3",
                "yaml",
            }:
                for alias in node.names:
                    imported[alias.asname or alias.name] = (node.module, alias.name)

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node, modules, imported)
            for rule in _RULES:
                matched = _matches(rule, node, name, modules, imported)
                if matched:
                    evidence_by_rule[rule].append(
                        Evidence(
                            kind=rule,
                            path=entry.relative_path,
                            detail=f"line {node.lineno}: {name or 'call'}",
                        )
                    )

    findings = [
        Finding(
            id=rule_data["id"],
            category="security",
            title=rule_data["title"],
            summary=f"{rule_data['summary']} {len(evidence_by_rule[rule])} call site(s) found.",
            severity=rule_data["severity"],
            confidence=rule_data["confidence"],
            evidence=evidence_by_rule[rule],
            limitations=[
                rule_data["limit"],
                "This legacy syntax check covers Python only; multilingual security measurements are reported separately by the language packs. Unrecognized aliases are not analyzed by this check.",
                "A pattern match is a review prompt, not proof of vulnerability or exploitability.",
                f"Rule reference: {rule_data['source']}",
            ],
        )
        for rule, rule_data in _RULES.items()
        if evidence_by_rule[rule]
    ]
    if parse_errors:
        findings.append(
            Finding(
                id="SEC-PY-PARSE-001",
                category="security",
                title="Some Python files could not be checked for security patterns",
                summary=f"{len(parse_errors)} Python file(s) were skipped because they were unreadable, oversized, or invalid syntax.",
                evidence=[
                    Evidence(kind="unparsed_source_file", path=path) for path in parse_errors
                ],
                limitations=["Security pattern coverage is partial for the listed source files."],
            )
        )
    status: AnalyzerState = "partial" if parse_errors else "completed"
    return (
        findings,
        status,
        (
            f"Checked {len(source_files) - len(parse_errors)} Python file(s) for {len(_RULES)} syntax-only security rules; {len(parse_errors)} could not be parsed. "
            "This is the legacy Python check; multilingual security measurements are reported separately by the language packs."
        )
        + not_graded,
    )
