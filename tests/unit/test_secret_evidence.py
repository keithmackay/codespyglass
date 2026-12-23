"""Live-looking needs evidence in the value, held to a measured precision (issue #101)."""

from __future__ import annotations

import hashlib
import json
import string
from dataclasses import asdict
from pathlib import Path

import pytest
from secret_fixtures import ALNUM, UPPER_DIGITS, pseudo_random, synthetic_secrets

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.secret_corroboration import (
    comparison_text,
    corroborate,
    gitleaks_source,
    host_source,
)
from codespyglass.analyzers.secret_scan import SecretMatch, scan_secret_lines, secret_rules
from codespyglass.analyzers.secret_values import is_random_value, is_secret_like_name
from codespyglass.analyzers.secrets_crypto import review_secrets_and_crypto
from codespyglass.insights.brief import build_brief
from codespyglass.priorities import exposed_secrets, refresh_exposed_secrets
from codespyglass.renderers.secrets_crypto import (
    render_secrets_crypto_html,
    render_secrets_crypto_markdown,
)

HEX = "0123456789abcdef"
DIGEST = hashlib.sha256(b"guide").hexdigest()


def _url(scheme: str, user: str, password: str, rest: str) -> str:
    """Assembled here so no connection address with a password is written in this file."""
    return f"{scheme}://{user}:" + f"{password}@{rest}"


# The non-secrets of issue #101 (A1 to D2), and false positives reported since. Add new ones here.
NOT_CREDENTIALS = [
    ("A1", "deploy/values.yaml", "jwtSecret: app-jwt-secret"),
    ("A2", "deploy/values.yaml", "routerJwtSecret: app-router-jwt-secret"),
    ("A3", "deploy/app.env", "JWT_SECRET=gcp-secret://app-jwt-secret"),
    ("A4", "deploy/app.env", "SEARCH_GATEWAY_API_KEY=gcp-secret://app-search-gateway-api-key"),
    ("A5", "src/a.ts", "OPENAI_API_KEY: 'team-llm-openai',"),
    ("A6", "src/a.ts", "export const DEFAULT_CREDENTIAL_SECRET = 'app-village-credential';"),
    ("A7", "src/a.py", 'HEADER_ACTING_USER_API_KEY = "x-acting-user-api-key"'),
    ("A8", "src/a.ts", "token: 'https://portal.api.corp.net/oauth2/token'"),
    ("A9", "run.sh", 'PRIVATE_KEY="$KEY_DIR/private-key.pem"'),
    ("A10", "run.sh", 'SERVER_TOKEN="$RANDOM$RANDOM$RANDOM$$"'),
    ("A11", "Dockerfile", '#     --secret="id=private_cloud_token,env=GH_TOKEN" .'),
    ("A12", "Dockerfile", '#     --secret="id=pgp_pkey,src=./pgp_pkey.key"\\'),
    ("B1", "src/a.json", '"key": "c2-backend-artefacts",'),
    ("B2", "src/a.json", '"key": "area.customer_revenue"'),
    ("B3", "src/a.json", '"key": "cosmos-normalized-ru",'),
    ("B4", "src/a.tsx", '<Line dataKey="evalPassRateHeldOut" name="Rate" />'),
    ("B5", "src/a.py", '"chat_token": "10/min",'),
    ("B6", "package-lock.json", '"jsonwebtoken": "^9.0.0"'),
    ("B7", "package-lock.json", '"js-tiktoken": "^1.0.12",'),
    ("B8", "provenance.json", f'"references/token-guide.md": "{DIGEST}",'),
    ("C1", "docker-compose.yml", "      POSTGRES_PASSWORD: postgres"),
    ("C2", "docker-compose.yml", "      POSTGRES_PASSWORD: temporal"),
    (
        "C3",
        "docker-compose.yml",
        "DATABASE_URL: " + _url("postgresql", "postgres", "postgres", "app-postgres:5432/flags"),
    ),
    ("C4", "development/a.yaml", 'password: "temporal"'),
    ("C5", "server/a_test.go", 'testPassword = "temporal"'),
    ("C6", "e2etests/login.py", 'PASSWORD = "Str0ngp4ssw0rd!"'),
    (
        "D1",
        "third_party/scan/url.go",
        r"urlPattern = regexp.MustCompile(`\bhttps://[^:\s]+:[^\s@]+@corp\.net/[^\s]+\.git\b`)",
    ),
    (
        "D2",
        "third_party/scan/url.go",
        "//   scheme://username[:password]@host[/path][?query][#fragment]",
    ),
    ("word password", "src/a.py", 'db_password = "correct-horse-battery"'),
    ("random value, not a secret name", "src/a.json", f'"sortKey": "{pseudo_random("s", 32)}"'),
]


def _credentials() -> list[tuple[str, str, str]]:
    """Invented credentials in real formats, built at test time."""
    found = []
    for seed in range(12):
        kit = synthetic_secrets(f"corpus-{seed}")
        connection = _url("postgres", "app", kit.db_password, "db.corp.net:5432/app")
        internal = _url("postgresql", "postgres", kit.db_password, "app-2-postgres:5432/app_db")
        api_key = pseudo_random(f"api-{seed}", 32)
        found += [
            ("aws", "src/a.py", f'AWS_ID = "{kit.aws_key_id}"'),
            ("github", "src/a.py", f"value = '{kit.github_token}'"),
            ("slack", "src/a.py", f"value = '{kit.slack_token}'"),
            ("stripe", "src/a.py", f"value = '{kit.stripe_key}'"),
            ("google", "src/a.js", f'x = "AI{"za"}{pseudo_random(f"g-{seed}", 35)}"'),
            ("key block", "deploy/id", kit.pem_block()),
            ("public database", "src/a.py", f'URL = "{connection}"'),
            ("cluster database", ".github/workflows/ci.yml", f'PG="{internal}"'),
            ("api key", "src/a.py", f'api_key = "{api_key}"'),
            ("env token", "app.env", f"SERVICE_TOKEN={pseudo_random(f'e-{seed}', 24)}"),
            ("password", "src/a.py", f'db_password = "{kit.password}"'),
            (
                "upstream client secret",
                "third_party/tool/auth.go",
                f'oauthClientSecret = "{pseudo_random(f"h-{seed}", 40, HEX)}"',
            ),
            (
                "upper-case key",
                "src/a.cs",
                f'signingKey = "{pseudo_random(f"u-{seed}", 40, UPPER_DIGITS)}"',
            ),
        ]
    return found


def _scan(text: str, path: str) -> list[SecretMatch]:
    return scan_secret_lines(text.splitlines(), path, rules=secret_rules(), salt=b"fixed")


def _live(text: str, path: str) -> bool:
    return any(match.live_looking for match in _scan(text, path))


def test_live_looking_precision_and_recall_on_the_corpus():
    wrong = [name for name, path, text in NOT_CREDENTIALS if _live(text, path)]
    credentials = _credentials()
    missed = [name for name, path, text in credentials if not _live(text, path)]
    right = len(credentials) - len(missed)
    # One kind of credential counts once, so many easy formats cannot hide false positives.
    kinds = {name for name, _, _ in credentials}
    assert len(kinds) / (len(kinds) + len(wrong)) >= 0.90, wrong
    assert right / len(credentials) >= 0.95, missed


@pytest.mark.parametrize(("name", "path", "text"), NOT_CREDENTIALS)
def test_no_corpus_non_secret_is_live_looking(name, path, text):
    assert not _live(text, path), name


def test_random_values_are_recognised_at_a_measured_rate():
    for alphabet in (HEX, ALNUM, ALNUM + "+/", string.ascii_lowercase + string.digits):
        for length in (24, 32, 40):
            hits = sum(
                is_random_value(pseudo_random(f"r-{seed}", length, alphabet))
                for seed in range(1000)
            )
            assert hits >= 970, (alphabet, length, hits)
    for value in ("MyCompanyApiKey2024", "app-search-gateway-api-key", "SuperSecretPassword123!"):
        assert not is_random_value(value), value


def test_only_qualified_keys_are_secret_like_names():
    for name in ("client_secret", "signingKey", "API_KEY", "storage-key", "x-auth", "apikey"):
        assert is_secret_like_name(name), name
    for name in ("key", "dataKey", "sortKey", "primary_key", "monkey", "keyboard"):
        assert not is_secret_like_name(name), name


@pytest.mark.parametrize(
    ("path", "user", "password", "host", "assessment", "exposure"),
    [
        ("compose.yaml", "app", "Rk3vQ9xLm2", "db:5432", "development_default", "local"),
        ("src/a.py", "app", "Rk3vQ9xLm2", "localhost", "development_default", "local"),
        ("src/a.py", "app", "Rk3vQ9xLm2", "127.0.0.2:5432", "development_default", "local"),
        ("ci.yml", "postgres", "postgres", "db", "development_default", "internal"),
        ("src/a.py", "user", "password", "db.corp.net", "placeholder", "public"),
        ("src/a.py", "admin", "password", "db.corp.net", "development_default", "public"),
        ("ci.yml", "app", "Rk3vQ9xLm2", "db", "credential", "internal"),
        ("src/a.py", "app", "Rk3vQ9xLm2", "10.1.2.3:5432", "credential", "internal"),
        ("src/a.py", "app", "Rk3vQ9xLm2", "db.corp.net", "credential", "public"),
        ("src/a.py", "postgres", "postgres", "db.corp.net", "credential", "public"),
    ],
)
def test_connection_passwords_are_judged_by_host_and_default(
    path, user, password, host, assessment, exposure
):
    (match,) = _scan(f'x = "{_url("postgres", user, password, host + "/app")}"', path)
    placeholder = "localhost" in host  # already a documented placeholder marker
    assert match.assessment == ("placeholder" if placeholder else assessment)
    assert (match.basis, match.exposure) == ("connection_password", exposure)


_PROXY = _url("http", "user", "password", "myproxy:3128")


@pytest.mark.parametrize(
    ("path", "line"),
    [
        (
            "packages/playwright-core/src/cli/program.ts",
            (
                ".option('--proxy-server <proxy>', 'specify proxy server, for example "
                f'"http://myproxy:3128", "{_PROXY}" or "socks5://myproxy:8080"\')'
            ),
        ),
        (
            "packages/utils/network.ts",
            (
                "// Moves credentials from the proxy string, e.g. "
                f'"{_url("http", "user", "pass", "myproxy:3128")}", into explicit fields.'
            ),
        ),
        ("src/a.py", f'x = "{_url("https", "username", "pwd", "git.corp.net/repo")}"'),
        ("src/a.py", f'x = "{_url("socks5", "svc", "pass", "myproxy:1080")}"'),
        ("src/cli.py", f'HELP = "Point it at {_url("http", "svc", "password", "myproxy")}."'),
        ("src/a.py", f'# for example "{_url("postgres", "app", "pwd", "db.corp.net/app")}"'),
    ],
)
def test_textbook_connection_addresses_are_placeholders(path, line):
    """Issue #220: stand-in users, passwords and hosts in help text and comments."""
    (match,) = _scan(line, path)
    assert match.assessment == "placeholder"


@pytest.mark.parametrize(
    "line",
    [
        f'# e.g. "{_url("postgres", "alice", "Rk3vQ9xLm2", "db.corp.net/app")}"',
        f'x = "{_url("postgres", "app", "Rk3vQ9xLm2", "proxy.corp.net/app")}"',
        f'x = "{_url("mysql", "root", "Rk3vQ9xLm2", "mysql.corp.net/app")}"',
        f'x = "{_url("https", "user", "Rk3vQ9xLm2", "db.corp.net/app")}"',
        f'x = "{_url("http", "user", "Rk3vQ9xLm2", "proxy:3128")}"',
        f'x = "{_url("amqp", "svc", "Rk3vQ9xLm2", "server:5672")}"  # such as rabbit',
        f'# e.g. "{_url("socks5", "alice", "Rk3vQ9xLm2", "proxy:1080")}"',
        f'x = "{_url("https", "username", "Rk3vQ9xLm2", "myserver/repo")}"',
    ],
)
def test_real_looking_connection_passwords_stay_credentials_beside_stand_ins(line):
    (match,) = _scan(line, "src/a.py")
    assert match.assessment == "credential"


def test_key_value_connection_strings_use_the_server_and_user():
    text = "Server=tcp:db.corp.net,1433;User ID=app;Password={}"
    (match,) = _scan(f'x = "{text.format("Rk3vQ9xLm2")}"', "src/a.cs")
    assert (match.assessment, match.exposure) == ("credential", "public")
    (match,) = _scan('x = "Server=(local);User ID=sa;Password=Rk3vQ9xLm2"', "src/a.cs")
    assert match.assessment == "development_default"


def _review(root: Path, files: dict[str, str]):
    items = []
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        items.append(FileInventory(relative, "", 1, 0, 1, len(content)))
    return review_secrets_and_crypto(root, items, scan_git_history=False, root_is_git=False)


def test_one_value_in_several_places_is_one_finding_with_its_locations(tmp_path):
    secrets = synthetic_secrets()
    line = 'PG="' + _url("postgresql", "postgres", secrets.db_password, "app-2-postgres/db") + '"\n'
    review = _review(
        tmp_path,
        {"ci/one.yml": line, "ci/two.yml": "a: b\n" + line, "vendor/x/one.yml": line},
    )
    part = review.section["secrets"]
    (row,) = part["findings"]
    assert (part["counts"]["total"], part["counts"]["locations"]) == (1, 3)
    assert part["counts"]["live_looking"] == 1 and row["origin"] == "team"
    assert [(p["path"], p["line"]) for p in row["locations"]] == [
        ("ci/one.yml", 1), ("ci/two.yml", 2), ("vendor/x/one.yml", 1)
    ]  # fmt: skip
    rated = exposed_secrets(review.section)
    assert "also in ci/two.yml:2, vendor/x/one.yml:1" in rated.examples[0].detail
    assert "password in a connection address (internal host name)" in rated.examples[0].detail
    assert secrets.db_password not in json.dumps(review.section) + str(asdict(rated))


def test_names_alone_never_grade_and_defaults_are_counted_apart(tmp_path):
    named = _review(tmp_path / "a", {"values.yaml": "JWT_SECRET: app-jwt-secret\n"})
    assert exposed_secrets(named.section).level == 4  # history was not available, nothing found
    named.section["secrets"]["history"]["state"] = "completed"
    rated = exposed_secrets(named.section)
    assert rated.level == 5
    assert rated.summary.startswith(
        "No confirmed credential was found; 1 value(s) named like a secret, to check."
    )
    compose = _review(tmp_path / "b", {"docker-compose.yml": "POSTGRES_PASSWORD: postgres\n"})
    assert exposed_secrets(compose.section).level == 4
    assert "1 development default(s)" in exposed_secrets(compose.section).summary


def _hosted(alerts, **features):
    evidence = {"features": {"secret_scanning": "enabled", **features}, "alerts": alerts}
    return {"repositories": [{"path": ".", "pipeline_evidence": {"advanced_security": evidence}}]}


def test_other_scanners_corroborate_rows_and_disagreement_is_stated(tmp_path):
    secrets = synthetic_secrets()
    section = _review(
        tmp_path,
        {
            "src/a.py": f"x = '{secrets.github_token}'\n",
            "src/b.py": f"y = 1\nx = '{secrets.slack_token}'\n",
        },
    ).section
    before = [exposed_secrets(section)]
    runs = [{"tool_id": "gitleaks", "status": "completed",
             "findings": [{"path": "src/b.py", "line": 2}, {"path": "src/c.py", "line": 9}]}]  # fmt: skip
    corroborate(section, [gitleaks_source(runs)])
    rows = {row["path"]: row for row in section["secrets"]["findings"]}
    assert rows["src/b.py"]["corroborated_by"] == ["gitleaks"]
    assert rows["src/a.py"]["corroborated_by"] == []
    (after,) = refresh_exposed_secrets(before, section)
    assert after.summary.startswith(
        "2 confirmed credential pattern(s) (1 corroborated by another scanner)"
    )
    assert "Gitleaks reports 2 candidate(s); 1 at a place listed here." in after.summary

    corroborate(section, [host_source(_hosted({"open_secrets": 0, "secret_locations": []}))])
    said = comparison_text(section["secrets"])
    assert said[1] == (
        "GitHub secret scanning is on with 0 open alert(s); push protection could not be read."
    )
    assert "evidence against a live provider credential" in said[2] and "not passwords" in said[2]
    places = [{"path": "src/a.py", "line": 1}]
    corroborate(section, [host_source(_hosted({"open_secrets": 1, "secret_locations": places}))])
    assert len(section["secrets"]["corroboration"]["sources"]) == 2  # replaced, not repeated
    assert section["secrets"]["corroboration"]["corroborated"] == 2
    page = render_secrets_crypto_html(section, escape=str, finding_href=lambda rule: "#" + rule)
    text = "\n".join(render_secrets_crypto_markdown(section, cell=str, code=str))
    for output in (page, text):
        assert "matches a documented credential format; also reported by Gitleaks" in output
        assert "GitHub secret scanning is on with 1 open alert(s)" in output


def test_host_source_states_what_was_not_read():
    assert host_source(None) is None and host_source({"repositories": [{}]}) is None
    off = _hosted(None)
    off["repositories"][0]["pipeline_evidence"]["advanced_security"]["features"] = {
        "secret_scanning": "not_enabled"
    }
    assert host_source(off)["status"] == "not_enabled"
    cut = host_source(_hosted({"open_secrets": 3, "secrets_complete": False}))
    assert (cut["status"], cut["reported"]) == ("partial", 3)
    assert gitleaks_source([{"tool_id": "gitleaks", "status": "failed", "findings": []}]) is None


def test_guesses_and_defaults_are_never_a_biggest_risk_when_the_host_has_no_alerts(tmp_path):
    files = {
        "src/a.py": f'api_key = "{pseudo_random("guess", 32)}"\n',
        "deploy/values.yaml": "JWT_SECRET: app-jwt-secret\n",
        "docker-compose.yml": "POSTGRES_PASSWORD: postgres\n",
    }
    section = _review(tmp_path, files).section
    alerts = {"open_secrets": 0, "secret_locations": []}
    corroborate(section, [host_source(_hosted(alerts, push_protection="enabled"))])
    rated = exposed_secrets(section)
    brief = build_brief([asdict(rated)])
    assert rated.level == 4 and brief["risks"] == []
    assert rated.summary.startswith("No confirmed credential was found; 1 random-looking value(s)")
    assert "is on with 0 open alert(s); push protection is on." in rated.summary
    assert len(section["secrets"]["findings"]) == 3  # still listed for checking


@pytest.mark.parametrize(
    ("state", "words"),
    [("enabled", "is on"), ("not_enabled", "is off"), ("unknown", "could not be read")],
)
def test_push_protection_is_stated_beside_the_alert_count(tmp_path, state, words):
    section = _review(tmp_path, {"a.py": "x = 1\n"}).section
    corroborate(section, [host_source(_hosted({"open_secrets": 2}, push_protection=state))])
    (text,) = comparison_text(section["secrets"])
    assert f"2 open alert(s); push protection {words}." in text


def test_vendored_patterns_are_labelled_unless_team_code_holds_them_too(tmp_path):
    line = f"x = '{synthetic_secrets().github_token}'\n"
    alone = _review(tmp_path / "a", {"vendor/lib/sample.py": line}).section
    (row,) = alone["secrets"]["findings"]
    assert row["upstream_example"] and row["live_looking"]
    rated = exposed_secrets(alone)
    assert rated.level == 2  # labelled, but graded like any other origin
    assert "1 only in vendored code, probably upstream example material" in rated.summary
    page = render_secrets_crypto_html(alone, escape=str, finding_href=str)
    assert "probably upstream example material" in page
    both = _review(tmp_path / "b", {"vendor/lib/sample.py": line, "src/a.py": line}).section
    (row,) = both["secrets"]["findings"]
    assert not row["upstream_example"] and row["path"] == "src/a.py"
