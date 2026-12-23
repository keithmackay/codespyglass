"""The secret action follows the evidence behind it (issue #100). Every value is invented."""

from __future__ import annotations

from dataclasses import asdict

import pytest
from secret_fixtures import pseudo_random, synthetic_secrets

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.analyzers.secret_corroboration import corroborate, host_source
from codespyglass.analyzers.secrets_crypto import review_secrets_and_crypto
from codespyglass.insights.brief import build_brief
from codespyglass.priorities import exposed_secrets
from codespyglass.renderers.secrets_crypto import render_secrets_crypto_html

ROTATE = "Rotate exposed credentials and purge them from Git history"
CHECK = "Check the possible secrets and move any real one to a secret store"
SECRETS = synthetic_secrets("actions")
WORD = pseudo_random("password", 18)


def _section(root, files):
    items = []
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
        items.append(FileInventory(name, "", 1, 0, 1, len(text)))
    return review_secrets_and_crypto(root, items, scan_git_history=False, root_is_git=False).section


def _url(host, user="app", password=WORD):
    return f"DATABASE_URL: postgres://{user}:{password}@{host}:5432/app\n"


def _outcome(section):
    rated = exposed_secrets(section)
    brief = build_brief([asdict(rated)])
    return rated, brief["actions"][0] if brief["actions"] else None, brief


INTERNAL = {"deploy/app.yaml": _url("orders-db")}
DEFAULTS = {
    "docker-compose.yml": _url("db", "postgres", "postgres"),
    "vendor/tool/docker-compose.yml": _url("db", "admin", "admin"),
}
GUESS = {"src/a.py": f'api_key = "{pseudo_random("guess", 32)}"\n'}


@pytest.mark.parametrize(
    ("files", "level", "title"),
    [
        ({"src/a.py": f"k = '{SECRETS.aws_key_id}'\n"}, 1, ROTATE),
        ({"src/a.py": f"k = '{SECRETS.github_token}'\n"}, 2, ROTATE),
        ({"src/key.pem": SECRETS.pem_block() + "\n"}, 1, ROTATE),
        ({"src/a.yaml": _url("db.shop.net")}, 3, CHECK),
        (INTERNAL, 3, CHECK),
        (DEFAULTS, 4, CHECK),
        (GUESS, 4, CHECK),
    ],
)
def test_title_and_priority_follow_the_evidence(tmp_path, files, level, title):
    rated, action, _ = _outcome(_section(tmp_path, files))
    assert (rated.level, action["title"], action["level"]) == (level, title, level)
    assert ("history" in action["how"]) is (title == ROTATE)
    if title == ROTATE:
        assert "because it stays readable there" in action["how"]


def test_defaults_and_an_internal_password_are_checked_not_purged(tmp_path):
    section = _section(tmp_path, {**DEFAULTS, **INTERNAL})
    rated, action, _ = _outcome(section)
    assert action["title"] == CHECK and rated.level == 3
    assert action["why"].startswith(
        "No confirmed provider credential was found; 1 password(s) in a connection address to an "
        "internal host; 2 development default(s)"
    )
    assert "move it to a secret and change it" in action["how"]
    assert "purge" not in action["how"] and "public host" not in action["how"]
    assert "Leave a local default as it is" in action["how"]
    page = render_secrets_crypto_html(section, escape=str, finding_href=str)
    assert "an internal host is a lower priority" in page and "filter-repo" not in page


def test_why_splits_confirmed_credentials_by_origin_and_guesses_apart(tmp_path):
    files = {
        "vendor/lib/sample.py": f"k = '{SECRETS.slack_token}'\n",
        "src/b.py": f"k = '{SECRETS.github_token}'\n",
        **GUESS,
    }
    rated, action, _ = _outcome(_section(tmp_path, files))
    assert action["why"].startswith(
        "2 confirmed credential pattern(s): 1 in team code, 1 only in vendored code, probably "
        "upstream example material; 1 random-looking value(s) under a secret-like name, to check"
    )
    assert "need a check first" in action["how"]
    assert [item.path for item in rated.examples] == [
        "src/b.py", "vendor/lib/sample.py", "src/a.py",
    ]  # fmt: skip


def test_one_value_in_several_files_is_one_start_here_item_naming_each(tmp_path):
    line = _url("orders-db")
    files = {
        "vendor/tool/app.yaml": _url("cache-db", password=pseudo_random("other", 18)),
        "deploy/a.yaml": line * 30,
        **{f"deploy/{name}.yaml": line for name in "bcdef"},
    }
    section = _section(tmp_path, files)
    _, action, _ = _outcome(section)
    first, second = action["examples"]
    assert first["path"] == "deploy/a.yaml" and second["path"] == "vendor/tool/app.yaml"
    assert all(f"deploy/{name}.yaml:1" in first["detail"] for name in "bcdef")
    assert "and 29 more" in first["detail"]
    assert WORD not in str(action)


def test_the_action_states_what_the_host_found(tmp_path):
    section = _section(tmp_path, INTERNAL)
    security = {
        "features": {"secret_scanning": "enabled", "push_protection": "enabled"},
        "alerts": {"open_secrets": 0, "secret_locations": []},
    }
    hosted = {"repositories": [{"path": ".", "pipeline_evidence": {"advanced_security": security}}]}
    corroborate(section, [host_source(hosted)])
    _, action, _ = _outcome(section)
    assert "is on with 0 open alert(s); push protection is on." in action["why"]
    assert "covers only the formats GitHub knows" in action["why"]


def test_clean_projects_and_test_values_get_no_secret_action(tmp_path):
    for index, files in enumerate(
        ({"src/a.py": "x = 1\n"}, {"tests/test_a.py": f"k = '{SECRETS.github_token}'\n"})
    ):
        assert _outcome(_section(tmp_path / str(index), files))[1] is None
