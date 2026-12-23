"""Parse scanned Python source once per scan, without echoing its warnings."""

from __future__ import annotations

import ast
import hashlib
import warnings
from collections import OrderedDict

# Several analyzers parse the same file in turn. Keep recent trees so a file
# is parsed once, but bound the cache by source size so large repositories
# cannot hold every tree in memory at once.
CACHE_SOURCE_BYTES = 8 * 1024 * 1024

_cache: OrderedDict[str, tuple[ast.Module, int]] = OrderedDict()
_cache_bytes = 0


def parse_python(source: str, filename: str) -> ast.Module:
    """Return the AST of scanned source; callers must not mutate it.

    Warnings the compiler raises about the scanned code (such as invalid
    escape sequences) describe the target project, not CodeSpyglass, so they
    are not printed. Parse errors still raise ``SyntaxError``.
    """
    global _cache_bytes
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
    if size <= CACHE_SOURCE_BYTES:
        _cache[key] = (tree, size)
        _cache_bytes += size
        while _cache_bytes > CACHE_SOURCE_BYTES:
            _, (_, evicted) = _cache.popitem(last=False)
            _cache_bytes -= evicted
    return tree


def clear_cache() -> None:
    """Drop every cached tree."""
    global _cache_bytes
    _cache.clear()
    _cache_bytes = 0
