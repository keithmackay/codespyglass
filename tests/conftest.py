"""Keep all test preferences and saved contacts away from real user settings."""

import pytest


@pytest.fixture(autouse=True)
def isolated_codespyglass_config(tmp_path, monkeypatch):
    monkeypatch.setenv("CODESPYGLASS_CONFIG_DIR", str(tmp_path / "isolated-codespyglass-config"))


@pytest.fixture(autouse=True)
def isolated_user_folders(tmp_path, monkeypatch):
    """No test, or command a test starts, can reach the real settings or cache folders.

    This matters most for the one-time adoption of folders saved under the
    former product name, which would otherwise move a developer's real folders.
    """
    home = tmp_path / "isolated-home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    for name in ("APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(name, str(home / name.lower()))
    monkeypatch.setattr("codespyglass.legacy_names.startup", lambda: None)


@pytest.fixture
def real_folder_prompt():
    """Request this to drive the guided folder tree instead of accepting its defaults."""


@pytest.fixture(autouse=True)
def default_guided_folder_selection(request, monkeypatch):
    """Guided-flow tests that are not about folders accept the default tree (#161).

    The folder step adds one prompt to the guided flow; tests of other steps keep
    their scripted answers by taking the defaults silently. Folder tests request
    ``real_folder_prompt`` to drive the real prompt.
    """
    if "real_folder_prompt" in request.fixturenames:
        return
    from codespyglass import setup_wizard
    from codespyglass.folder_selection import FolderChoices, build_folder_selection

    def accept_defaults(root, ask, tell, *, excludes=(), vendored=(), suggestions=None):
        return FolderChoices(), build_folder_selection(root, excludes=excludes, vendored=vendored)

    monkeypatch.setattr(setup_wizard, "guided_folder_choices", accept_defaults)


@pytest.fixture(autouse=True)
def no_prepared_osv_binary(monkeypatch):
    """Never let a developer's prepared OSV-Scanner make a test hit the network."""
    monkeypatch.setattr(
        "codespyglass.optional_tools.prepared_osv_executable", lambda cache_dir=None: None
    )


@pytest.fixture(autouse=True)
def no_advisory_alias_requests(monkeypatch):
    """No test asks OSV.dev for an alias record; a test that needs one supplies its own."""

    def unavailable(identifier):
        raise OSError("network access is disabled in tests")

    monkeypatch.setattr("codespyglass.advisory_aliases.fetch_osv_record", unavailable)


@pytest.fixture(autouse=True)
def isolated_saved_credentials(monkeypatch):
    """No test reads a developer's .env from the working directory or keeps loaded values."""
    from codespyglass import env_file

    env_file.forget_loaded()
    monkeypatch.setattr(env_file, "_launch_directory", lambda: None)
    for name in env_file.ALLOWED_KEYS:
        monkeypatch.delenv(name, raising=False)
    yield
    env_file.forget_loaded()


_FAKE_GIT_LOG = """
import json, sys, time
source, returncode, stderr, linger = sys.argv[1:5]
args = json.loads(sys.argv[5])
if source.endswith(".py"):
    exec(compile(open(source, encoding="utf-8").read(), source, "exec"))
else:
    with open(source, "rb") as handle:
        sys.stdout.buffer.write(handle.read())
sys.stdout.buffer.flush()
sys.stderr.write(stderr)
sys.stderr.flush()
time.sleep(float(linger))
sys.exit(int(returncode))
"""


@pytest.fixture
def fake_git_log(monkeypatch, tmp_path):
    """Make every streamed ``git log`` run a fake that prints fixed or generated output.

    ``install(output=...)`` prints bytes or text; ``install(script=...)`` runs Python
    that writes to ``sys.stdout.buffer`` (for output too large to keep in a file).
    A script sees Git's arguments as ``args`` (to honour ``--max-count``). ``linger``
    keeps the fake running after its output, to exercise the deadline.
    Other Git commands still run real Git."""
    import json
    import sys

    from codespyglass import git_stream

    real = git_stream.git_command
    calls: list[list[str]] = []

    def install(output=b"", *, script=None, returncode=0, stderr="", linger=0.0):
        index = len(list(tmp_path.glob("fake-git-log-*")))
        if script is not None:
            source = tmp_path / f"fake-git-log-{index}.py"
            source.write_text(script, encoding="utf-8")
        else:
            source = tmp_path / f"fake-git-log-{index}.bin"
            source.write_bytes(output.encode("utf-8") if isinstance(output, str) else output)

        def command(root, args):
            if "log" not in args:
                return real(root, args)
            calls.append(list(args))
            return [
                sys.executable,
                "-c",
                _FAKE_GIT_LOG,
                str(source),
                str(returncode),
                stderr,
                str(linger),
                json.dumps(list(args)),
            ]

        monkeypatch.setattr(git_stream, "git_command", command)
        return calls

    return install
