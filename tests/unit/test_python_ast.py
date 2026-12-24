import ast
import warnings

import pytest

from codespyglass import python_ast
from codespyglass.analyzers.complexity import analyze_python_complexity
from codespyglass.analyzers.data_layer import analyze_data_layer
from codespyglass.analyzers.observability import analyze_observability_standards
from codespyglass.analyzers.security import analyze_python_security
from codespyglass.python_ast import parse_python

# An invalid escape sequence: Python 3.12+ warns about it while compiling.
NOISY_SOURCE = 'import re\n\nPATTERN = re.compile("\\(")\n\n\ndef run():\n    return PATTERN\n'


@pytest.fixture(autouse=True)
def _empty_cache():
    python_ast.clear_cache()
    yield
    python_ast.clear_cache()


def _count_parses(monkeypatch):
    calls = []
    real_parse = ast.parse

    def counting_parse(*args, **kwargs):
        calls.append(kwargs.get("filename"))
        return real_parse(*args, **kwargs)

    monkeypatch.setattr(python_ast.ast, "parse", counting_parse)
    return calls


def test_analyzers_parse_each_file_once_without_warnings(tmp_path, monkeypatch):
    # #187: four analyzers each re-parsed every file, and each parse printed
    # the scanned file's SyntaxWarning again.
    (tmp_path / "noisy.py").write_text(NOISY_SOURCE, encoding="utf-8")
    calls = _count_parses(monkeypatch)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        analyze_python_complexity(tmp_path)
        analyze_python_security(tmp_path)
        analyze_observability_standards(tmp_path, [])
        analyze_data_layer(tmp_path, [])

    assert calls == ["noisy.py"]
    assert [w for w in caught if issubclass(w.category, SyntaxWarning | DeprecationWarning)] == []


def test_parse_errors_still_raise_and_are_not_cached(monkeypatch):
    calls = _count_parses(monkeypatch)
    for _ in range(2):
        with pytest.raises(SyntaxError) as error:
            parse_python("def broken(:\n", "broken.py")
        assert error.value.filename == "broken.py"
    assert len(calls) == 2


def test_cache_is_bounded_by_source_size(monkeypatch):
    monkeypatch.setattr(python_ast, "CACHE_SOURCE_CHARS", 40)
    calls = _count_parses(monkeypatch)
    first = "value = 1  # padding padding\n"
    second = "other = 2  # padding padding\n"
    parse_python(first, "a.py")
    parse_python(second, "b.py")  # evicts the first: both do not fit
    parse_python(second, "b.py")
    parse_python(first, "a.py")
    assert calls == ["a.py", "b.py", "a.py"]


def test_scan_scoped_clears_the_cache_even_on_error():
    @python_ast.scan_scoped
    def scan():
        parse_python("x = 1\n", "x.py")
        raise RuntimeError("scan failed")

    with pytest.raises(RuntimeError):
        scan()
    assert python_ast._cache == {}
