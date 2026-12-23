"""Parse scanned Python source once per scan, without echoing its warnings."""

from __future__ import annotations

import ast
import functools
import hashlib
import warnings
from collections import OrderedDict
from collections.abc import Callable
from typing import ParamSpec, TypeVar

_P = ParamSpec("_P")
_R = TypeVar("_R")

# Several analyzers parse the same file in turn. Keep recent trees so a file
# is parsed once, but bound the cache by source length (characters) so large
# repositories cannot hold every tree in memory at once. A tree takes many
# times its source's size, so this bound keeps roughly 100-300 MB resident at
# most. Analyzers walk every file in turn, so once a repository's Python
# exceeds the bound the later passes miss and parse again; the warnings stay
# suppressed either way.
CACHE_SOURCE_CHARS = 2 * 1024 * 1024

_cache: OrderedDict[str, tuple[ast.Module, int]] = OrderedDict()
_cache_chars = 0


def parse_python(source: str, filename: str) -> ast.Module:
    """Return the AST of scanned source; callers must not mutate it.

    Warnings the compiler raises about the scanned code (such as invalid
    escape sequences) describe the target project, not CodeSpyglass, so they
    are not printed. Parse errors still raise ``SyntaxError``.
    """
    global _cache_chars
    key = hashlib.sha256(source.encode("utf-8", "surrogatepass")).hexdigest()
    cached = _cache.get(key)
    if cached is not None:
        _cache.move_to_end(key)
        return cached[0]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        warnings.simplefilter("ignore", DeprecationWarning)
        tree = ast.parse(source, filename=filename)
    size = len(source)
    if size <= CACHE_SOURCE_CHARS:
        _cache[key] = (tree, size)
        _cache_chars += size
        while _cache_chars > CACHE_SOURCE_CHARS:
            _, (_, evicted) = _cache.popitem(last=False)
            _cache_chars -= evicted
    return tree


def clear_cache() -> None:
    """Drop every cached tree."""
    global _cache_chars
    _cache.clear()
    _cache_chars = 0


def scan_scoped(function: Callable[_P, _R]) -> Callable[_P, _R]:
    """Clear the cache when ``function`` returns, so no scanned source outlives a scan."""

    @functools.wraps(function)
    def wrapper(*args: _P.args, **kwargs: _P.kwargs) -> _R:
        try:
            return function(*args, **kwargs)
        finally:
            clear_cache()

    return wrapper
