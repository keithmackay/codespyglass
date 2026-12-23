"""Values that cannot be secrets, or only name one, are told apart by their shape."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from secret_fixtures import pseudo_random

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.secret_scan import SecretMatch, scan_secret_lines, secret_rules
from codespyglass.analyzers.secret_values import cannot_be_secret, is_identifier
from codespyglass.analyzers.secrets_crypto import review_secrets_and_crypto


def _scan(text: str, path: str = "src/app.py") -> list[SecretMatch]:
    return scan_secret_lines(text.splitlines(), path, rules=secret_rules(), salt=b"fixed")


def _review(root: Path, files: dict[str, str]):
    items = []
    for relative, content in files.items():
        (root / relative).write_text(content, encoding="utf-8")
        items.append(FileInventory(relative, "", 1, 0, 1, len(content)))
    return review_secrets_and_crypto(root, items)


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
