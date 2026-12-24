"""Collect database and tenant-isolation evidence without judging architecture fit."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from codespyglass.analyzers.dependencies import Dependency, team_dependencies
from codespyglass.discovery import discover_files
from codespyglass.file_classification import not_graded_suffix, team_code_entries
from codespyglass.models import AnalyzerState, Evidence, Finding
from codespyglass.python_ast import parse_python

MAX_SOURCE_BYTES = 10 * 1024 * 1024

# Exact package identities are evidence of declarations, not runtime database use.
# Package names are scoped to an ecosystem: e.g. npm's pg is not a Python import.
DATABASE_PACKAGES = {
    "sqlalchemy": "SQLAlchemy / relational databases",
    "django": "Django ORM / relational databases",
    "psycopg": "PostgreSQL",
    "psycopg2": "PostgreSQL",
    "asyncpg": "PostgreSQL",
    "mysqlclient": "MySQL or MariaDB",
    "pymysql": "MySQL or MariaDB",
    "aiomysql": "MySQL or MariaDB",
    "pymongo": "MongoDB",
    "motor": "MongoDB",
    "redis": "Redis",
    "cassandra-driver": "Apache Cassandra",
    "neo4j": "Neo4j",
    "elasticsearch": "Elasticsearch",
    "opensearch-py": "OpenSearch",
    "pynamodb": "Amazon DynamoDB",
    "boto3": "AWS services (database service not established)",
}

DATABASE_DEPENDENCIES = {
    "pypi": {
        **DATABASE_PACKAGES,
        "psycopg2-binary": "PostgreSQL",
    },
    # EF provider identities: https://learn.microsoft.com/en-us/ef/core/providers/
    "nuget": {
        "microsoft.entityframeworkcore": (
            "Entity Framework Core ORM (database engine not established)"
        ),
        "microsoft.entityframeworkcore.relational": (
            "Entity Framework Core relational abstraction (database engine not established)"
        ),
        "microsoft.entityframeworkcore.sqlite": "SQLite / EF Core provider",
        "microsoft.entityframeworkcore.sqlite.core": "SQLite / EF Core provider",
        "microsoft.entityframeworkcore.sqlserver": "SQL Server / Azure SQL / EF Core provider",
        "npgsql.entityframeworkcore.postgresql": "PostgreSQL / EF Core provider",
        "pomelo.entityframeworkcore.mysql": "MySQL or MariaDB / EF Core provider",
        "microsoft.entityframeworkcore.cosmos": "Azure Cosmos DB / EF Core provider",
        "microsoft.entityframeworkcore.inmemory": (
            "EF Core in-memory provider (persistent database not established)"
        ),
    },
    "npm": {
        "pg": "PostgreSQL",
        "mysql2": "MySQL or MariaDB",
        "sqlite3": "SQLite",
        "mongodb": "MongoDB",
        "redis": "Redis",
        "@prisma/client": "Prisma ORM (database engine not established)",
        "prisma": "Prisma ORM tooling (database engine not established)",
    },
    "maven": {
        "org.postgresql:postgresql": "PostgreSQL / JDBC driver",
        "com.mysql:mysql-connector-j": "MySQL / JDBC driver",
        "mysql:mysql-connector-java": "MySQL / JDBC driver",
        "org.xerial:sqlite-jdbc": "SQLite / JDBC driver",
    },
    # DBAL and ORM are abstractions; neither identifies a particular engine.
    # https://www.doctrine-project.org/projects/doctrine-dbal/en/stable/reference/introduction.html
    "composer": {
        "doctrine/dbal": "Doctrine DBAL (database engine not established)",
        "doctrine/orm": "Doctrine ORM (database engine not established)",
    },
}

PYTHON_DATABASE_IMPORTS = {
    **{name: technology for name, technology in DATABASE_PACKAGES.items() if "-" not in name},
    "cassandra": "Apache Cassandra",
    "opensearchpy": "OpenSearch",
    "sqlite3": "SQLite",
}


def _declared_database_technology(dependency: Dependency) -> str | None:
    """Respect ecosystem identity and normalization; do not infer from substrings."""
    name = dependency.name
    if dependency.ecosystem == "pypi":
        name = re.sub(r"[-_.]+", "-", name).casefold()
    elif dependency.ecosystem == "nuget":
        name = name.casefold()
    return DATABASE_DEPENDENCIES.get(dependency.ecosystem, {}).get(name)


DATABASE_ARTIFACTS = {
    "alembic.ini": "Alembic migration configuration",
    "prisma.schema": "Prisma schema",
    "schema.prisma": "Prisma schema",
    "database.yml": "database configuration artifact",
    "ormconfig.json": "TypeORM configuration artifact",
    "ormconfig.js": "TypeORM configuration artifact",
    "ormconfig.ts": "TypeORM configuration artifact",
    "knexfile.js": "Knex configuration artifact",
    "knexfile.ts": "Knex configuration artifact",
}

TENANT_NAMES = {"tenant_id", "tenantid", "organization_id", "org_id", "account_id"}
JSON_FIELDS = {"jsonfield", "jsonb", "jsonbfield"}
SHAPE_FIELDS = {
    **{name: "flexible JSON/document-shaped field" for name in JSON_FIELDS},
    "arrayfield": "array-valued field",
    "vectorfield": "vector-valued field",
    "textfield": "long-text field",
    "binaryfield": "binary/blob field",
    "filefield": "file-reference field",
}
MONEY_FIELD_HINTS = ("amount", "price", "cost", "balance", "total", "fee", "payment")
SQL_COLUMN = re.compile(
    r"^\s*[\"`\[]?([A-Za-z_][A-Za-z0-9_$]*)[\"`\]]?\s+"
    r"(double\s+precision|character\s+varying|timestamp(?:\s+with(?:out)?\s+time\s+zone)?|"
    r"numeric|decimal|float8?|real|double|jsonb?|text|bytea|blob|vector(?:\s*\([^)]*\))?"
    r"|varchar(?:\s*\([^)]*\))?|char(?:acter)?(?:\s*\([^)]*\))?)"
    r"(?=\s|,|;|$)",
    re.IGNORECASE,
)
CREATE_TABLE = re.compile(r"^\s*create\s+(?:temporary\s+)?table\b", re.IGNORECASE)
ROW_SECURITY = re.compile(r"\balter\s+table\b.*\benable\s+row\s+level\s+security\b", re.IGNORECASE)
CREATE_POLICY = re.compile(r"^\s*create\s+policy\b", re.IGNORECASE)


def _python_evidence(
    path: str, source: str
) -> tuple[list[Evidence], list[Evidence], list[Evidence], list[Evidence], bool]:
    try:
        tree = parse_python(source, path)
    except (SyntaxError, ValueError, RecursionError):
        return [], [], [], [], True

    databases: list[Evidence] = []
    tenancy: list[Evidence] = []
    storage_shapes: list[Evidence] = []
    type_candidates: list[Evidence] = []
    seen_modules: set[str] = set()
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules = [alias.name.split(".", 1)[0] for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules = [node.module.split(".", 1)[0]]
        else:
            modules = []
        for module in modules:
            if module in PYTHON_DATABASE_IMPORTS and module not in seen_modules:
                seen_modules.add(module)
                databases.append(
                    Evidence(
                        kind="database_import",
                        path=path,
                        detail=f"Python import indicates {PYTHON_DATABASE_IMPORTS[module]}",
                    )
                )

        names: set[str] = set()
        if isinstance(node, ast.Name):
            names.add(node.id.casefold())
        elif isinstance(node, ast.Attribute):
            names.add(node.attr.casefold())
        elif isinstance(node, (ast.arg, ast.keyword)) and node.arg is not None:
            names.add(node.arg.casefold())
        for name in names & TENANT_NAMES:
            tenancy.append(
                Evidence(
                    kind="tenant_identifier_candidate",
                    path=path,
                    detail=f"line {getattr(node, 'lineno', 1)}: identifier {name}",
                )
            )
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Attribute) and node.func.attr.casefold() in {
            "filter",
            "filter_by",
        }:
            tenant_keywords = [
                keyword.arg.casefold()
                for keyword in node.keywords
                if keyword.arg and keyword.arg.casefold() in TENANT_NAMES
            ]
            if tenant_keywords:
                tenancy.append(
                    Evidence(
                        kind="tenant_scoped_filter_candidate",
                        path=path,
                        detail=(
                            f"line {node.lineno}: {node.func.attr} call includes "
                            f"{', '.join(sorted(set(tenant_keywords)))}"
                        ),
                    )
                )
        field_name = (
            node.func.id.casefold()
            if isinstance(node.func, ast.Name)
            else node.func.attr.casefold()
            if isinstance(node.func, ast.Attribute)
            else ""
        )
        target_names: list[str] = []
        parent = parents.get(node)
        if isinstance(parent, (ast.Assign, ast.AnnAssign)):
            target = (
                parent.targets[0]
                if isinstance(parent, ast.Assign) and parent.targets
                else (parent.target if isinstance(parent, ast.AnnAssign) else None)
            )
            if isinstance(target, ast.Name):
                target_names.append(target.id.casefold())
        if field_name in SHAPE_FIELDS:
            storage_shapes.append(
                Evidence(
                    kind="storage_shape_field_candidate",
                    path=path,
                    detail=f"line {node.lineno}: {field_name} indicates {SHAPE_FIELDS[field_name]}",
                )
            )
        if field_name == "floatfield" and any(
            hint in target for target in target_names for hint in MONEY_FIELD_HINTS
        ):
            type_candidates.append(
                Evidence(
                    kind="floating_point_monetary_field_candidate",
                    path=path,
                    detail=(
                        f"line {node.lineno}: FloatField assigned to a monetary-looking field; "
                        "review precision and rounding requirements"
                    ),
                )
            )
    return databases, tenancy, storage_shapes, type_candidates, False


def _sql_evidence(path: str, source: str) -> tuple[list[Evidence], list[Evidence], list[Evidence]]:
    tenancy: list[Evidence] = []
    storage_shapes: list[Evidence] = []
    type_candidates: list[Evidence] = []
    in_create_table = False
    for line_number, line in enumerate(source.splitlines(), start=1):
        candidate = line.split("--", 1)[0].strip()
        if not candidate:
            continue
        if ROW_SECURITY.search(candidate):
            tenancy.append(
                Evidence(
                    kind="sql_row_level_security_enabled_candidate",
                    path=path,
                    detail=f"line {line_number}: statement enables row-level security",
                )
            )
        if CREATE_POLICY.search(candidate):
            tenancy.append(
                Evidence(
                    kind="sql_row_level_security_policy_candidate",
                    path=path,
                    detail=f"line {line_number}: CREATE POLICY statement present",
                )
            )
        if CREATE_TABLE.match(candidate):
            in_create_table = True
        if in_create_table:
            match = SQL_COLUMN.match(candidate.rstrip(","))
            if match:
                column_name, sql_type = match.groups()
                normalized_type = " ".join(sql_type.casefold().split())
                if column_name.casefold() in TENANT_NAMES:
                    tenancy.append(
                        Evidence(
                            kind="sql_tenant_column_candidate",
                            path=path,
                            detail=f"line {line_number}: column identifier {column_name}",
                        )
                    )
                if normalized_type in {
                    "json",
                    "jsonb",
                    "text",
                    "bytea",
                    "blob",
                } or normalized_type.startswith("vector"):
                    shape = {
                        "json": "flexible JSON/document-shaped column",
                        "jsonb": "flexible JSON/document-shaped column",
                        "text": "long-text column",
                        "bytea": "binary/blob column",
                        "blob": "binary/blob column",
                    }.get(normalized_type, "vector-valued column")
                    storage_shapes.append(
                        Evidence(
                            kind="sql_storage_shape_candidate",
                            path=path,
                            detail=f"line {line_number}: {normalized_type} indicates {shape}",
                        )
                    )
                if normalized_type in {
                    "float",
                    "float4",
                    "float8",
                    "real",
                    "double",
                    "double precision",
                } and any(hint in column_name.casefold() for hint in MONEY_FIELD_HINTS):
                    type_candidates.append(
                        Evidence(
                            kind="sql_floating_point_monetary_column_candidate",
                            path=path,
                            detail=(
                                f"line {line_number}: {normalized_type} used for a monetary-looking "
                                "column; review precision and rounding requirements"
                            ),
                        )
                    )
        if in_create_table and ";" in candidate:
            in_create_table = False
    return tenancy, storage_shapes, type_candidates


def analyze_data_layer(
    root: Path,
    dependencies: list[Dependency],
    excludes: tuple[str, ...] = (),
    exclude_paths: tuple[Path, ...] = (),
) -> tuple[list[Finding], AnalyzerState, str]:
    dependencies, dependencies_left_out = team_dependencies(dependencies)
    databases: list[Evidence] = []
    tenancy: list[Evidence] = []
    storage_shapes: list[Evidence] = []
    type_candidates: list[Evidence] = []
    for dependency in dependencies:
        technology = _declared_database_technology(dependency)
        if technology:
            databases.append(
                Evidence(
                    kind="database_dependency",
                    path=dependency.source_path,
                    detail=(
                        f"declared {dependency.ecosystem} package: {dependency.name}; "
                        f"related technology: {technology}"
                    ),
                )
            )

    parse_errors: list[str] = []
    source_count = 0
    sql_source_count = 0
    # Generated and vendored files are not the team's code; they are counted, not graded.
    team_files, files_left_out = team_code_entries(
        discover_files(root, excludes=excludes, include_hidden=True, exclude_paths=exclude_paths)
    )
    for entry in team_files:
        artifact = DATABASE_ARTIFACTS.get(entry.path.name.casefold())
        relative = entry.relative_path.casefold()
        if artifact:
            databases.append(
                Evidence(
                    kind="database_configuration_artifact",
                    path=entry.relative_path,
                    detail=f"filename convention: {artifact}; values not inspected",
                )
            )
        if relative.startswith(("migrations/", "migration/", "db/migrate/")):
            databases.append(
                Evidence(
                    kind="database_migration_artifact",
                    path=entry.relative_path,
                    detail="migration-directory path convention; file contents not interpreted",
                )
            )
        suffix = entry.path.suffix.casefold()
        if suffix == ".sql":
            sql_source_count += 1
            try:
                if entry.path.stat().st_size > MAX_SOURCE_BYTES:
                    raise OSError("SQL source exceeds analyzer size limit")
                sql_source = entry.path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                parse_errors.append(entry.relative_path)
                continue
            tenant_items, shape_items, type_items = _sql_evidence(entry.relative_path, sql_source)
            tenancy.extend(tenant_items)
            storage_shapes.extend(shape_items)
            type_candidates.extend(type_items)
            continue
        if suffix != ".py":
            continue
        source_count += 1
        try:
            if entry.path.stat().st_size > MAX_SOURCE_BYTES:
                raise OSError("source exceeds analyzer size limit")
            source = entry.path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            parse_errors.append(entry.relative_path)
            continue
        db_items, tenant_items, shape_items, type_items, parse_error = _python_evidence(
            entry.relative_path, source
        )
        databases.extend(db_items)
        tenancy.extend(tenant_items)
        storage_shapes.extend(shape_items)
        type_candidates.extend(type_items)
        if parse_error:
            parse_errors.append(entry.relative_path)

    findings: list[Finding] = []
    if databases:
        findings.append(
            Finding(
                id="DATA-DATABASE-EVIDENCE-001",
                category="data_layer",
                title="Database technology evidence detected",
                summary=f"Detected {len(databases)} dependency, import, migration-path, or configuration-name evidence item(s).",
                evidence=databases,
                limitations=[
                    "Declared packages, imports, filenames, and migration paths are clues; they do not prove a database is active or identify its runtime configuration.",
                    "Configuration contents and connection strings are not read or reported.",
                    "Dependency matches use an explicit ecosystem-scoped catalog; generic ORM or abstraction packages do not establish a database engine. Unmapped packages remain unknown.",
                ],
            )
        )
    if tenancy:
        findings.append(
            Finding(
                id="DATA-TENANCY-EVIDENCE-001",
                category="data_layer",
                title="Tenant-related schema and query evidence detected",
                summary=f"Detected {len(tenancy)} Python or SQL identifier, filter, or row-security evidence item(s) that may relate to tenant scoping.",
                evidence=tenancy,
                limitations=[
                    "Identifier presence does not establish tenant isolation, correct query scoping, or multi-tenancy; inspect authorization, data access paths, policies, and tests.",
                    "SQL row-level-security and policy detection is lexical; policy presence does not establish correct predicates, grants, or enforcement for every application role.",
                    "No candidate detected means unknown, not single-tenant.",
                ],
            )
        )
    if storage_shapes:
        findings.append(
            Finding(
                id="DATA-STORAGE-SHAPE-EVIDENCE-001",
                category="data_layer",
                title="Specialized storage field clues detected",
                summary=f"Detected {len(storage_shapes)} Python or SQL field declaration(s) suggesting flexible JSON, array, vector, long-text, binary, or file-reference shapes.",
                evidence=storage_shapes,
                limitations=[
                    "Field types describe declared shapes only; they do not reveal data volume, access patterns, indexing, or whether the chosen storage technology fits the workload.",
                    "JSON/document-shaped data in a relational database is not inherently a design problem.",
                ],
            )
        )
    if type_candidates:
        findings.append(
            Finding(
                id="DATA-TYPE-REVIEW-001",
                category="data_layer",
                title="Potential numeric precision review candidate detected",
                summary=f"Detected {len(type_candidates)} floating-point field declaration(s) assigned to monetary-looking names in Python or SQL.",
                evidence=type_candidates,
                limitations=[
                    "Field names are heuristic clues and may not represent money; precision requirements depend on domain, units, and rounding policy.",
                    "This is a review prompt, not a definitive defect finding.",
                ],
            )
        )
    if parse_errors:
        findings.append(
            Finding(
                id="DATA-PY-PARSE-001",
                category="data_layer",
                title="Some source files could not be checked for data-layer clues",
                summary=f"{len(parse_errors)} Python or SQL source file(s) were unreadable, oversized, or invalid syntax.",
                evidence=[
                    Evidence(kind="unparsed_source_file", path=path) for path in parse_errors
                ],
                limitations=[
                    "Python and SQL data-layer evidence coverage is partial.",
                    "SQL detection is based on line-level syntax patterns rather than a SQL parser; dynamic or multiline constructs may be missed, and string/comment examples may produce clues.",
                ],
            )
        )
    state: AnalyzerState = "partial" if parse_errors else "completed"
    return (
        findings,
        state,
        (
            f"Inspected {len(dependencies)} dependency record(s), {source_count} Python and "
            f"{sql_source_count} SQL source file(s), "
            f"and repository artifact names; found {len(databases)} database, "
            f"{len(tenancy)} tenancy, {len(storage_shapes)} storage-shape, and "
            f"{len(type_candidates)} type-review evidence item(s); {len(parse_errors)} Python or SQL file(s) "
            "could not be parsed or read."
        )
        + not_graded_suffix(
            (files_left_out, "file(s)"), (dependencies_left_out, "dependency record(s)")
        ),
    )
