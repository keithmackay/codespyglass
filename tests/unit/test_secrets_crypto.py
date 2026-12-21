"""Native secret and cryptography review: rules, states, bounds and priorities."""

from __future__ import annotations

import hashlib
import json
import subprocess
import uuid
from dataclasses import asdict, replace
from pathlib import Path

import pytest
from secret_fixtures import pseudo_random, synthetic_secrets

from codespyglass.analyzers import secret_scan
from codespyglass.analyzers.crypto_review import (
    build_crypto_rules,
    crypto_rules,
    scan_crypto_lines,
)
from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.review_rules import (
    MAX_FILE_BYTES,
    MAX_LINE_CHARS,
    CatalogueError,
    is_test_or_example_path,
    load_catalogue,
    parse_catalogue,
)
from codespyglass.analyzers.secret_scan import (
    HistoryResult,
    build_secret_rules,
    scan_history,
    scan_secret_lines,
    scan_working_tree,
    secret_rules,
)
from codespyglass.analyzers.secret_values import cannot_be_secret, is_identifier, is_word_structured
from codespyglass.analyzers.secrets_crypto import review_secrets_and_crypto
from codespyglass.models import Evidence, Finding
from codespyglass.priorities import build_priority_assessments

SALT = b"fixed-test-salt"


def _scan(text: str, path: str = "src/app.py") -> list[secret_scan.SecretMatch]:
    return scan_secret_lines(text.splitlines(), path, rules=secret_rules(), salt=SALT)


def _crypto(text: str, path: str, file_type: str) -> list:
    matches, _ = scan_crypto_lines(text.splitlines(), path, file_type, crypto_rules())
    return matches


def _write(root: Path, relative: str, content: str | bytes) -> FileInventory:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    data = content.encode("utf-8") if isinstance(content, str) else content
    path.write_bytes(data)
    return FileInventory(relative, "", 1, 0, 1, len(data), b"\x00" in data)


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _repo(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    _git(root, "config", "user.name", "Fixture Author")
    _git(root, "config", "user.email", "fixture@example.invalid")
    _git(root, "config", "commit.gpgsign", "false")
    _git(root, "config", "core.autocrlf", "false")


def _commit(root: Path, message: str = "change") -> None:
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", message)


# Catalogues ---------------------------------------------------------------------------


def test_catalogues_are_versioned_dated_and_every_rule_has_a_source():
    for name in ("secret-rules-v1.json", "crypto-rules-v1.json"):
        catalogue = load_catalogue(name)
        assert catalogue.version == "1.0.0"
        assert len(catalogue.reviewed) == 10
        for rule in catalogue.data["rules"]:
            assert rule["source"].startswith("https://"), rule["id"]
    assert len(secret_rules().rules) >= 20
    crypto = crypto_rules()
    categories = {rule.category for rule in crypto.rules}
    assert {"weak", "quantum_vulnerable", "post_quantum", "inventory"} <= categories


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda data: data.update(version=""), "version"),
        (lambda data: data.update(reviewed="18 Dec 2026"), "reviewed"),
        (lambda data: data["rules"].append(dict(data["rules"][0])), "duplicate"),
        (lambda data: data["rules"][0].update(source="http://insecure.example"), "https"),
        (lambda data: data["rules"][0].pop("source"), "source"),
        (lambda data: data.update(rules=[]), "rules"),
    ],
)
def test_malformed_catalogue_envelopes_are_rejected(mutate, message):
    data = json.loads(json.dumps(load_catalogue("secret-rules-v1.json").data))
    mutate(data)
    with pytest.raises(CatalogueError, match=message):
        parse_catalogue(json.dumps(data))
    with pytest.raises(CatalogueError):
        parse_catalogue("{not json")


def test_invalid_rule_patterns_and_file_types_are_rejected():
    secret_data = json.loads(json.dumps(load_catalogue("secret-rules-v1.json").data))
    secret_data["rules"][0]["pattern"] = "(unclosed"
    with pytest.raises(CatalogueError, match="invalid pattern"):
        build_secret_rules(parse_catalogue(json.dumps(secret_data)))
    crypto_data = json.loads(json.dumps(load_catalogue("crypto-rules-v1.json").data))
    crypto_data["rules"][0]["patterns"]["cobol"] = ["MD5"]
    with pytest.raises(CatalogueError, match="unknown file type"):
        build_crypto_rules(parse_catalogue(json.dumps(crypto_data)))
    crypto_data = json.loads(json.dumps(load_catalogue("crypto-rules-v1.json").data))
    crypto_data["rules"][0]["category"] = "scary"
    with pytest.raises(CatalogueError, match="category"):
        build_crypto_rules(parse_catalogue(json.dumps(crypto_data)))


# Secret detection -------------------------------------------------------------------


def test_confirmed_formats_are_detected_as_live_looking_with_fingerprints():
    secrets = synthetic_secrets()
    text = "\n".join(
        [
            f'AWS_ID = "{secrets.aws_key_id}"',
            f"github = '{secrets.github_token}'",
            f"slack = '{secrets.slack_token}'",
            f"stripe = '{secrets.stripe_key}'",
            f"DATABASE_URL = 'postgres://app:{secrets.db_password}@db.internal:5432/app'",
            secrets.pem_block(),
        ]
    )
    matches = _scan(text, "src/settings.py")
    by_rule = {match.rule_id: match for match in matches}
    assert set(by_rule) >= {
        "SECRET-AWS-ACCESS-KEY-ID-001",
        "SECRET-GITHUB-TOKEN-001",
        "SECRET-SLACK-TOKEN-001",
        "SECRET-STRIPE-KEY-001",
        "SECRET-URL-CREDENTIALS-001",
        "SECRET-PRIVATE-KEY-001",
    }
    assert by_rule["SECRET-PRIVATE-KEY-001"].line == 6
    for match in matches:
        assert match.confidence == "confirmed_pattern"
        assert match.live_looking, match.rule_id
        assert match.fingerprint and len(match.fingerprint) == 12
    assert by_rule["SECRET-AWS-ACCESS-KEY-ID-001"].severity == "critical"
    # Confirmed lines are never double counted by the heuristics.
    assert all(match.rule_id != "SECRET-ASSIGNMENT-001" for match in matches)


def test_heuristics_cover_secret_named_literals_and_high_entropy_values():
    secrets = synthetic_secrets()
    entropy = pseudo_random("entropy", 32)
    matches = _scan(
        "\n".join(
            [
                f'db_password = "{secrets.password}"',
                f'signing_key_material = "{entropy}"',
            ]
        )
    )
    assert [(match.rule_id, match.line) for match in matches] == [
        ("SECRET-ASSIGNMENT-001", 1),
        ("SECRET-HIGH-ENTROPY-001", 2),
    ]
    assert all(match.confidence == "heuristic" and match.live_looking for match in matches)


@pytest.mark.parametrize(
    ("line", "path"),
    [
        ('"key": "disk-usage-warning-level"', "src/a.json"),
        ("key: 'archive-old-records-daily'", "src/a.ts"),
        ('"contextKey": "orderMatchContextKey"', "src/a.json"),
        ('dataKey="passRatePercentByRegion"', "src/a.jsx"),
        ('"styleToken":"body-text-10"', "src/a.json"),
        ('KEY_DRAFTS_PATCH = "key-drafts-patch-1234"', "src/a.py"),
        ('"model_env_key": "JUDGE_MODEL_IDENTIFIER"', "src/a.json"),
        (f'"key": "sum-{pseudo_random("sum", 32)}"', "web/package-lock.json"),
    ],
)
def test_identifiers_and_lock_file_checksums_are_not_secret_candidates(line, path):
    assert _scan(line, path) == []


@pytest.mark.parametrize(
    ("line", "path"),
    [
        ("ADMIN_PASSWORD: app-admin-password", "deploy/values.yaml"),
        ('"serverKeySecret": "app-environment-key"', "deploy/values.json"),
        ('"owner_token": "content"', "src/schema.json"),
    ],
)
def test_names_of_secrets_are_listed_but_not_rated_live(line, path):
    matches = _scan(line, path)
    assert matches and not any(match.live_looking for match in matches)


def test_issue_96_sample_has_no_live_looking_candidate(tmp_path):
    files = {
        "rules.json": '{ "items": [ {"key": "disk-usage-warning"}, {"key": "area.customer_revenue"},'
        ' {"key": "c2-backup-restore-check"} ] }',
        "package-lock.json": '{ "packages": { "node_modules/a": { "dependencies": '
        '{ "jsonwebtoken": "^9.0.0", "js-tiktoken": "^1.0.12" } } } }',
        "values.yaml": "secrets:\n  JWT_SECRET: app-jwt-secret\n  OPENAI_API_KEY: 'team-llm-openai'\n",
    }
    secrets = _review(tmp_path, files).section["secrets"]
    assert [(row["path"], row["line"]) for row in secrets["findings"]] == [
        ("values.yaml", 2),
        ("values.yaml", 3),
    ]
    assert all(row["secret_name"] and not row["live_looking"] for row in secrets["findings"])
    counts = secrets["counts"]
    assert (counts["total"], counts["live_looking"]) == (2, 0)
    assert (counts["secret_name"], counts["placeholder_or_test"]) == (2, 0)


@pytest.mark.parametrize(
    ("line", "path"),
    [
        ('"jsonwebtoken": "^9.0.0"', "package.json"),
        ('"js-tiktoken": ">=1.0.12,<2.0.0"', "src/a.json"),
        ('"auth-token": "workspace:*"', "package.json"),
        ('"chat_token": "10/min"', "src/limits.py"),
        ("token: 'https://portal.api.example.net/oauth2/token'", "src/a.ts"),
        ('SERVER_TOKEN="$RANDOM$RANDOM$RANDOM$$"', "run.sh"),
        ('PRIVATE_KEY="$KEY_DIR/private-key.pem"', "run.sh"),
        ('session_token = "/run/secrets/session"', "src/a.py"),
        ('#     --secret="id=private_cloud_token,env=GH_TOKEN" .', "Dockerfile"),
        (f'"references/api-key.md": "{hashlib.sha256(b"guide").hexdigest()}"', "manifest.json"),
        (f'"signing-key.pem": "sha256:{hashlib.sha256(b"k").hexdigest()}"', "sums.json"),
    ],
)
def test_versions_addresses_paths_and_checksums_are_not_secret_candidates(line, path):
    assert _scan(line, path) == []


@pytest.mark.parametrize(
    ("line", "path"),
    [
        ("JWT_SECRET=vault-secret://app-jwt-secret", "app.env"),
        ("SEARCH_API_KEY=vault-secret://app-search-gateway-api-key", "app.env"),
        ("export const DEFAULT_SECRET = 'app-village-credential';", "src/a.ts"),
        ('HEADER_USER_API_KEY = "x-acting-user-api-key"', "src/a.py"),
    ],
)
def test_names_and_secret_store_addresses_are_marked_as_names(line, path):
    matches = _scan(line, path)
    assert matches and all(m.secret_name and not m.live_looking for m in matches)


def test_value_shapes_do_not_hide_random_or_chosen_secrets():
    digits, lower = "0123456789", "abcdefghijklmnopqrstuvwxyz"
    for alphabet in (lower, lower + digits, lower.upper() + lower + digits):
        hidden = 0
        for seed in range(2000):
            raw = pseudo_random(f"shape-{seed}", 20, alphabet)
            grouped = "-".join(raw[index : index + 4] for index in range(0, 20, 4))
            hidden += any(is_identifier(v) or cannot_be_secret(v, "a.py") for v in (raw, grouped))
        assert hidden <= 10, alphabet  # at most 0.5%
    for value in ("Sunny$Day99!", "$ecretWord2024", "2024-Winter!", "p4ss/W0rd+x9Q2z"):
        assert not cannot_be_secret(value, "run.sh"), value
    key = pseudo_random("url", 32)
    assert _scan(f'token = "https://hooks.example.net/in/{key}"')
    digest = hashlib.sha256(b"real").hexdigest()
    assert _scan(f'"client_secret": "{digest}"', "src/a.json")[0].live_looking


def test_random_values_and_word_passwords_stay_live_looking():
    for seed in range(200):
        value = pseudo_random(f"live-{seed}", 32)
        for name in ("storageKey", "key", "signing_key_material"):
            matches = _scan(f'{name} = "{value}"')
            assert matches and matches[0].live_looking, (name, seed)
        assert _scan(f'styleToken = "{value}"')[0].live_looking
        digest = hashlib.sha256(value.encode()).hexdigest()
        assert not is_word_structured(digest) and not is_word_structured(digest[:20])
    assert _scan('db_password = "correct-horse-battery"')[0].live_looking


def test_headline_and_action_separate_confirmed_patterns_from_heuristics(tmp_path):
    from codespyglass.insights.brief import build_brief

    secrets = synthetic_secrets()
    heuristic = {"src/a.py": f'db_password = "{secrets.password}"'}

    def row(files, name):
        section = _review(tmp_path / name, files).section
        rows = build_priority_assessments(secrets_crypto=section)
        return next(item for item in rows if item.metric_id == "security.exposed_secrets")

    only = row(heuristic, "one")
    assert "(0 confirmed credential pattern(s) and 1 heuristic candidate(s))" in only.summary
    assert only.level == 3 and only.action.startswith("Check each live-looking heuristic")
    both = row({**heuristic, "src/b.py": f"token = '{secrets.github_token}'"}, "two")
    assert "(1 confirmed credential pattern(s) and 1 heuristic candidate(s))" in both.summary
    assert both.level < 3 and both.action.startswith("Start with the confirmed patterns")
    assert both.examples[0].path == "src/b.py"
    titles = [
        next(a["title"] for a in build_brief([asdict(item)])["actions"]) for item in (only, both)
    ]
    assert titles == [
        "Check the possible secrets and rotate any real credential",
        "Rotate exposed credentials and purge them from Git history",
    ]


def test_partial_secret_scans_are_named_in_the_brief_and_called_a_lower_bound(tmp_path):
    from codespyglass.analyzers.secrets_crypto import secret_coverage_gaps
    from codespyglass.insights.enrich import InsightOptions, build_insights

    section = _review(
        tmp_path, {"src/a.py": f"token = '{synthetic_secrets().github_token}'"}
    ).section
    assert secret_coverage_gaps(section) == []  # complete; history was not requested
    section["secrets"]["working_tree"].update(
        status="partial", files_scanned=1200, files_not_reached=4321
    )
    section["secrets"]["history"].update(
        state="limit_reached", status="partial", commits_scanned=175, commits_available=14383
    )
    files = [{"path": "src/a.py", "lines": 1, "category": "source"}]
    insights = build_insights(
        tmp_path,
        {"secrets_crypto_review": section, "files": files},
        [],
        InsightOptions(delivery=False),
    )
    notes = " ".join(insights["brief"]["unmeasured"])
    assert "Secret scan of the working tree: Partial: 1,200 file(s) were checked; 4,321" in notes
    assert "Secret scan of the Git history: 175 of 14,383 non-merge commit(s)" in notes
    assert "--secret-history-commits" in notes
    rows = build_priority_assessments(secrets_crypto=section)
    summary = next(row.summary for row in rows if row.metric_id == "security.exposed_secrets")
    assert summary.endswith("so these counts are a lower bound.")


@pytest.mark.parametrize("state", ["disabled", "not_repository", "no_commits", "completed"])
def test_history_that_was_not_wanted_or_is_complete_is_not_a_gap(state):
    from codespyglass.analyzers.secrets_crypto import secret_coverage_gaps

    review = {"secrets": {"working_tree": {"status": "completed"}, "history": {"state": state}}}
    assert secret_coverage_gaps(review) == []


def test_env_style_rule_only_applies_to_configuration_files():
    value = pseudo_random("env", 20)
    assert [m.rule_id for m in _scan(f"API_TOKEN={value}", ".env.production")] == [
        "SECRET-ENV-ASSIGNMENT-001"
    ]
    assert _scan(f"token = make_token({value})", "src/app.py") == []


@pytest.mark.parametrize(
    "line",
    [
        'password = os.environ["DB_PASSWORD"]',
        'token = "${TOKEN}"',
        'api_key: "{{ secrets.api_key }}"',
        'password_label = "Enter your password"',
        'password = "password"',
        'token_type = "bearer"',
        'SECRET_CATALOGUE = "secret-rules-v1.json"',
        'secret_key = f"prefix{value}suffix"',
        f'session_key = "{uuid.UUID(int=0x6F1C2B9E3A4D4C8E9B7A0D2F5E6A1B3C)}"',
        "nothing to see here",
    ],
)
def test_references_labels_and_ordinary_values_are_not_reported(line):
    assert _scan(line) == []


@pytest.mark.parametrize(
    "line",
    [
        'api_key = "your-api-key-here"',
        'password = "changeme-please"',
        'AWS_ID = "AK' + 'IAIOSFODNN7EXAMPLE"',
        'client_secret = "xxxxxxxxxxxxxxxx"',
    ],
)
def test_placeholder_values_are_marked_not_scored_as_live(line):
    matches = _scan(line)
    assert matches, line
    assert all(match.likely_placeholder and not match.live_looking for match in matches)


def test_test_and_example_paths_are_marked():
    secrets = synthetic_secrets()
    for path in ("tests/test_login.py", "examples/config.py", "src/app.test.js", "README.md"):
        assert is_test_or_example_path(path)
        matches = _scan(f"token = '{secrets.github_token}'", path)
        assert matches and all(match.test_or_example for match in matches)
    assert not is_test_or_example_path("src/latest/config.py")


def test_fingerprints_group_repeats_and_are_keyed_by_the_salt():
    token = synthetic_secrets().github_token
    first = _scan(f"a = '{token}'\nb = '{token}'")
    assert first[0].fingerprint == first[1].fingerprint
    other = scan_secret_lines([f"a = '{token}'"], "x.py", rules=secret_rules(), salt=b"other")
    assert other[0].fingerprint != first[0].fingerprint
    assert first[0].fingerprint not in hashlib.sha256(token.encode()).hexdigest()


def test_crlf_files_keep_line_numbers(tmp_path):
    token = synthetic_secrets().github_token
    item = _write(tmp_path, "src/app.py", f"x = 1\r\ny = 2\r\nt = '{token}'\r\n")
    result = scan_working_tree(tmp_path, [item], rules=secret_rules(), salt=SALT)
    assert [(m.path, m.line) for m in result.matches] == [("src/app.py", 3)]


def test_binary_oversized_unreadable_and_long_line_inputs_are_bounded(tmp_path):
    token = synthetic_secrets().github_token
    binary = _write(tmp_path, "assets/blob.bin", b"\x00\x01" + token.encode())
    hidden_nul = replace(
        _write(tmp_path, "data/odd.txt", b"a\x00" + token.encode()), is_binary=False
    )
    huge = replace(_write(tmp_path, "data/huge.txt", "x\n"), bytes=MAX_FILE_BYTES + 1)
    missing = FileInventory("gone.py", "", 1, 0, 1, 10)
    long_line = _write(tmp_path, "min.js", "a" * (MAX_LINE_CHARS + 1) + token + "\nok = 1\n")
    malformed = _write(tmp_path, "latin.txt", b"caf\xe9 \xff\xfe token\n")
    result = scan_working_tree(
        tmp_path,
        [binary, hidden_nul, huge, missing, long_line, malformed],
        rules=secret_rules(),
        salt=SALT,
    )
    assert result.matches == []
    assert result.skipped_binary == 2
    assert result.skipped_size == ["data/huge.txt"]
    assert result.unreadable == ["gone.py"]
    assert result.lines_truncated == 1
    assert result.files_scanned == 2
    assert result.status == "partial"


def test_working_tree_time_budget_marks_unreached_files(tmp_path):
    items = [_write(tmp_path, f"f{index}.py", "x = 1\n") for index in range(3)]
    ticks = iter([0.0, 0.0, 0.0, 999.0, 999.0])
    result = scan_working_tree(
        tmp_path, items, rules=secret_rules(), salt=SALT, timeout=10, clock=lambda: next(ticks)
    )
    assert result.files_not_reached == 1
    assert result.status == "partial"


def test_key_container_files_are_flagged_by_name_without_reading_values(tmp_path):
    item = _write(tmp_path, "deploy/server.p12", b"\x00binary keystore")
    result = scan_working_tree(tmp_path, [item], rules=secret_rules(), salt=SALT)
    assert [(m.rule_id, m.line, m.fingerprint) for m in result.matches] == [
        ("SECRET-KEY-CONTAINER-FILE-001", None, None)
    ]


# Git history ------------------------------------------------------------------------


def test_history_states_are_explicit_and_never_silent(tmp_path):
    rules = secret_rules()
    assert scan_history(tmp_path, rules=rules, salt=SALT, commit_limit=0).state == "disabled"
    plain = tmp_path / "plain"
    plain.mkdir()
    assert scan_history(plain, rules=rules, salt=SALT).state == "not_repository"
    empty = tmp_path / "empty"
    _repo(empty)
    assert scan_history(empty, rules=rules, salt=SALT).state == "no_commits"


def test_history_finds_removed_secrets_and_reports_the_commit_limit(tmp_path):
    root = tmp_path / "repo"
    _repo(root)
    token = synthetic_secrets().github_token
    (root / "app.py").write_text(f"x = 1\ntoken = '{token}'\n", encoding="utf-8")
    _commit(root, "add")
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    _commit(root, "remove")
    (root / "other.py").write_text("y = 2\n", encoding="utf-8")
    _commit(root, "more")

    full = scan_history(root, rules=secret_rules(), salt=SALT, commit_limit=10)
    assert full.state == "completed"
    assert [(m.rule_id, m.path, m.line, m.source) for m in full.matches] == [
        ("SECRET-GITHUB-TOKEN-001", "app.py", 2, "history")
    ]
    assert full.matches[0].commit and len(full.matches[0].commit) == 12

    limited = scan_history(root, rules=secret_rules(), salt=SALT, commit_limit=1)
    assert limited.state == "limit_reached"
    assert limited.status == "partial"
    assert limited.commits_scanned == 1 and limited.commits_available == 3

    excluded = scan_history(
        root, rules=secret_rules(), salt=SALT, path_allowed=lambda path: path != "app.py"
    )
    assert excluded.matches == []


def test_history_output_limit_and_partial_clone_are_partial_states(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    _repo(root)
    (root / "a.py").write_text("x = 1\n", encoding="utf-8")
    _commit(root)
    limited = scan_history(root, rules=secret_rules(), salt=SALT, max_bytes=1)
    assert limited.state == "output_limit" and limited.status == "partial"

    real = secret_scan._git_value

    def partial_clone(path, *args):
        if args[:2] == ("config", "--get"):
            return 0, "origin"
        return real(path, *args)

    monkeypatch.setattr(secret_scan, "_git_value", partial_clone)
    assert scan_history(root, rules=secret_rules(), salt=SALT).state == "partial_clone"


def test_history_repeats_of_working_tree_values_are_counted_once(tmp_path):
    root = tmp_path / "repo"
    _repo(root)
    token = synthetic_secrets().github_token
    (root / "app.py").write_text(f"token = '{token}'\n", encoding="utf-8")
    _commit(root)
    item = FileInventory("app.py", "Python", 1, 0, 1, (root / "app.py").stat().st_size)
    review = review_secrets_and_crypto(root, [item], salt=SALT)
    secrets = review.section["secrets"]
    assert [row["source"] for row in secrets["findings"]] == ["working_tree"]
    assert secrets["history"]["repeats_of_other_rows"] == 1
    assert secrets["history"]["state"] == "completed"


# Cryptography -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "text, path, file_type, rule_id",
    [
        (
            "const h = crypto.createHash('md5')",
            "src/a.js",
            "javascript",
            "CRYPTO-WEAK-HASH-MD5-001",
        ),
        (
            'Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");',
            "A.java",
            "jvm",
            "CRYPTO-WEAK-CIPHER-DES-001",
        ),
        ("cipher = AES.new(key, AES.MODE_ECB)", "a.py", "python", "CRYPTO-WEAK-MODE-ECB-001"),
        (
            "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;",
            "nginx.conf",
            "config",
            "CRYPTO-WEAK-TLS-VERSION-001",
        ),
        ("tls.Config{InsecureSkipVerify: true}", "main.go", "go", "CRYPTO-WEAK-TLS-VERIFY-001"),
        ("ctx = ssl._create_unverified_context()", "a.py", "python", "CRYPTO-WEAK-TLS-VERIFY-001"),
        ("curl -k https://internal/api", "deploy.sh", "shell", "CRYPTO-WEAK-TLS-VERIFY-001"),
        ("const token = Math.random().toString(36)", "a.js", "javascript", "CRYPTO-WEAK-RNG-001"),
        ("curve = 'secp192r1'", "a.py", "python", "CRYPTO-WEAK-EC-CURVE-001"),
        (
            'iv = b"' + pseudo_random("iv", 16) + '"',
            "a.py",
            "python",
            "CRYPTO-WEAK-HARDCODED-KEY-001",
        ),
        ("openssl dhparam -out dh.pem 1024", "gen.sh", "shell", "CRYPTO-WEAK-KEY-DH-SHORT-001"),
        ("cipher = ARC4.new(key)", "a.py", "python", "CRYPTO-WEAK-CIPHER-RC4-001"),
        ("ssl_ciphers ECDHE-RSA-RC4-SHA;", "nginx.conf", "config", "CRYPTO-WEAK-CIPHER-RC4-001"),
    ],
)
def test_weak_cryptography_rules(text, path, file_type, rule_id):
    matches = _crypto(text, path, file_type)
    assert rule_id in {match.rule_id for match in matches}
    match = next(item for item in matches if item.rule_id == rule_id)
    assert match.category == "weak" and match.line == 1


def test_key_size_threshold_and_quantum_category_are_separate():
    short = _crypto(
        "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)", "a.py", "python"
    )
    assert [(m.rule_id, m.key_bits) for m in short] == [("CRYPTO-WEAK-KEY-RSA-SHORT-001", 1024)]
    strong = _crypto(
        "k = rsa.generate_private_key(public_exponent=65537, key_size=4096)", "a.py", "python"
    )
    assert [(m.rule_id, m.category) for m in strong] == [
        ("CRYPTO-PQ-RSA-001", "quantum_vulnerable")
    ]
    ecc = _crypto('KeyPairGenerator.getInstance("EC")', "A.java", "jvm")
    assert [m.category for m in ecc] == ["quantum_vulnerable"]
    pqc = _crypto("kem = 'ML-KEM-768'", "a.py", "python")
    assert [m.category for m in pqc] == ["post_quantum"]


@pytest.mark.parametrize(
    "text, path, file_type",
    [
        ("ssl_ciphers HIGH:!aNULL:!RC4;", "nginx.conf", "config"),
        ('NOTE = "RC4, DES and MD5 are rejected by policy"', "a.py", "python"),
        ("SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1", "httpd.conf", "config"),
        ("context.options |= ssl.OP_NO_TLSv1", "a.py", "python"),
        ("min_tls_version = '1.2'", "main.tf", "config"),
        ("ctx.minimum_version = ssl.TLSVersion.TLSv1_2", "a.py", "python"),
        ("const n = Math.random() * width", "a.js", "javascript"),
        ("digest = hashlib.md5(data).hexdigest()", "a.py", "python"),
        ("requests.get(url, verify=False)", "a.py", "python"),
        ('salt = os.environ["SALT"]', "a.py", "python"),
        ("x = a.archive_iv_count", "a.py", "python"),
    ],
)
def test_crypto_negatives_and_rules_owned_by_existing_packs(text, path, file_type):
    assert [m for m in _crypto(text, path, file_type) if m.category == "weak"] == []


def test_existing_pack_rules_are_referenced_not_double_counted(tmp_path):
    item = _write(tmp_path, "app.py", "import hashlib\nhashlib.md5(b'x')\n")
    existing = Finding(
        "SEC-PY-HASH-WEAK-001",
        "security",
        "Legacy MD5 or SHA-1 hash constructor detected",
        "1 call",
        evidence=[Evidence("weak_hash", "app.py", "line 2")],
    )
    review = review_secrets_and_crypto(
        tmp_path, [item], existing_findings=[existing], scan_git_history=False, salt=SALT
    )
    crypto = review.section["cryptography"]
    assert crypto["counts"]["weak"] == 0
    assert crypto["related_existing_findings"] == [
        {
            "finding_id": "SEC-PY-HASH-WEAK-001",
            "title": existing.title,
            "occurrences": 1,
            "counted_in": "security.source_patterns",
        }
    ]


def test_only_file_types_present_are_reported(tmp_path):
    items = [_write(tmp_path, "notes.md", "We use MD5 and RSA.\n")]
    review = review_secrets_and_crypto(tmp_path, items, scan_git_history=False, salt=SALT)
    crypto = review.section["cryptography"]
    assert crypto["file_types_present"] == []
    assert crypto["catalogue"]["applicable_rule_count"] == 0
    assert crypto["status"] == "skipped"
    statuses = {status.name: status for status in review.analyzers}
    assert statuses["crypto_review"].status == "skipped"
    python = review_secrets_and_crypto(
        tmp_path, [_write(tmp_path, "a.py", "x = 1\n")], scan_git_history=False, salt=SALT
    )
    assert [row["id"] for row in python.section["cryptography"]["file_types_present"]] == ["python"]


def test_lockfiles_and_key_material_files(tmp_path):
    items = [
        _write(tmp_path, "package-lock.json", '{"integrity": "sha512-abc", "x": "RC4"}'),
        _write(tmp_path, "certs/server.crt", "certificate text\n"),
    ]
    crypto = review_secrets_and_crypto(tmp_path, items, scan_git_history=False, salt=SALT).section[
        "cryptography"
    ]
    assert crypto["findings"] == []
    assert crypto["key_material_files"] == [
        {
            "path": "certs/server.crt",
            "kind": "certificate",
            "origin": "team",
            "origin_reason": "No generated, build-output or vendored path rule matched.",
        }
    ]


# Review, priorities and determinism -------------------------------------------------


def _review(tmp_path: Path, files: dict[str, str], **kwargs):
    items = [_write(tmp_path, path, content) for path, content in files.items()]
    return review_secrets_and_crypto(tmp_path, items, scan_git_history=False, salt=SALT, **kwargs)


def _levels(section) -> dict[str, int | None]:
    rows = build_priority_assessments(secrets_crypto=section)
    return {
        row.metric_id: row.level
        for row in rows
        if row.metric_id in {"security.exposed_secrets", "security.cryptography"}
    }


@pytest.mark.parametrize(
    ("counts", "expected"),
    [
        (
            {"total": 2302, "live_looking": 817},
            (
                "2302 secret candidate(s): 817 live-looking and 1485 marked test, example, "
                "placeholder or secret name (the 500 highest-priority are listed)"
            ),
        ),
        (
            None,
            "500 secret candidate(s): 500 live-looking and 0 marked test, example, placeholder or secret name.",
        ),
        (
            {"total": True, "live_looking": 1},
            "500 secret candidate(s): 500 live-looking and 0 marked test, example, placeholder or secret name.",
        ),
    ],
)
def test_secret_summary_uses_complete_counts_not_the_capped_rows(tmp_path, counts, expected):
    section = _review(
        tmp_path, {"src/a.py": f"token = '{synthetic_secrets().github_token}'"}
    ).section
    secrets = section["secrets"]
    secrets["findings"] = secrets["findings"][:1] * 500
    secrets["counts"] = counts
    rows = build_priority_assessments(secrets_crypto=section)
    summary = next(row.summary for row in rows if row.metric_id == "security.exposed_secrets")
    assert summary.startswith(expected)


def test_priority_levels_follow_the_rubric(tmp_path):
    secrets = synthetic_secrets()
    cases = [
        ({"src/a.py": f"k = '{secrets.aws_key_id}'\n"}, 1),
        ({"src/a.py": f"k = '{secrets.github_token}'\n"}, 2),
        ({"src/a.py": f"password = '{secrets.password}'\n"}, 3),
        ({"tests/test_a.py": f"k = '{secrets.github_token}'\n"}, 4),
        ({"src/a.py": "x = 1\n"}, 4),  # clean tree, but history was not scanned
    ]
    for index, (files, expected) in enumerate(cases):
        base = tmp_path / f"case{index}"
        base.mkdir()
        assert _levels(_review(base, files).section)["security.exposed_secrets"] == expected

    crypto_cases = [
        ({"main.go": "c := tls.Config{InsecureSkipVerify: true}\n"}, 2),
        ({"a.js": "crypto.createHash('md5')\n"}, 3),
        ({"A.java": 'KeyPairGenerator.getInstance("RSA");\n'}, 4),
        ({"tests/a.js": "crypto.createHash('md5')\n"}, 4),
        ({"a.py": "x = 1\n"}, 5),
        ({"notes.md": "nothing\n"}, None),
    ]
    for index, (files, expected) in enumerate(crypto_cases):
        base = tmp_path / f"crypto{index}"
        base.mkdir()
        assert _levels(_review(base, files).section)["security.cryptography"] == expected


def test_clean_tree_with_complete_history_earns_best_practice(tmp_path):
    root = tmp_path / "repo"
    _repo(root)
    (root / "a.py").write_text("x = 1\n", encoding="utf-8")
    _commit(root)
    item = FileInventory("a.py", "Python", 1, 0, 1, 6)
    review = review_secrets_and_crypto(root, [item], salt=SALT)
    assert _levels(review.section)["security.exposed_secrets"] == 5


def test_unavailable_review_is_ungraded():
    assert _levels(None) == {"security.exposed_secrets": None, "security.cryptography": None}


def test_review_is_deterministic_for_a_fixed_salt(tmp_path):
    secrets = synthetic_secrets()
    files = {
        "src/b.py": f"k = '{secrets.github_token}'\npassword = '{secrets.password}'\n",
        "src/a.js": "crypto.createHash('md5')\nMath.random() // token\n",
    }
    first = _review(tmp_path, files).section
    second = review_secrets_and_crypto(
        tmp_path,
        [FileInventory(p, "", 1, 0, 1, len(c)) for p, c in reversed(list(files.items()))],
        scan_git_history=False,
        salt=SALT,
    ).section
    assert first == second
    other_salt = review_secrets_and_crypto(
        tmp_path,
        [FileInventory(p, "", 1, 0, 1, len(c)) for p, c in files.items()],
        scan_git_history=False,
        salt=b"different",
    ).section
    strip = lambda rows: [{k: v for k, v in row.items() if k != "fingerprint"} for row in rows]
    assert strip(first["secrets"]["findings"]) == strip(other_salt["secrets"]["findings"])
    assert (
        first["secrets"]["findings"][0]["fingerprint"]
        != other_salt["secrets"]["findings"][0]["fingerprint"]
    )


def test_findings_evidence_is_capped_and_values_absent(tmp_path):
    token = synthetic_secrets().github_token
    content = "".join(f"t{index} = '{token}'\n" for index in range(80))
    review = _review(tmp_path, {"src/many.py": content})
    finding = next(item for item in review.findings if item.id == "SECRET-GITHUB-TOKEN-001")
    assert len(finding.evidence) == 50
    assert "30 further location(s)" in finding.limitations[0]
    assert token not in json.dumps([vars(item) for item in finding.evidence])
    assert len(review.section["secrets"]["findings"]) == 80


def test_history_result_status_mapping_covers_every_state():
    for state in secret_scan.HISTORY_STATE_STATUS:
        assert HistoryResult(state, 5).status in {"completed", "partial", "skipped", "failed"}


def test_windows_style_paths_are_classified():
    assert is_test_or_example_path("tests\\fixtures\\keys.py")
