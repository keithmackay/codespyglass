"""Per-file inventory metrics."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path

from codespyglass.discovery import detect_language


@dataclass(frozen=True)
class FileInventory:
    path: str
    language: str
    loc: int
    blank_lines: int
    total_lines: int
    bytes: int
    is_binary: bool = False


# Binary formats whose bytes may contain no NUL at all (an uncompressed PDF is mostly
# ASCII). Counting their bytes as lines would inflate headline LOC, so these extensions
# and leading signatures mark a file binary however its content sniffs. SVG and other
# text assets are deliberately absent: they are text and keep their line counts. So are
# extensions that also name text formats (.lib for KiCad or Liberty libraries, .db for
# DNS zone files, .obj for Wavefront models) and native binaries, archives and blobs
# (.so, .exe, .tar, .bin), which always contain NUL bytes and need no extension rule.
# Keep this a subset of the classifier's asset formats (a test checks it).
BINARY_ONLY_SUFFIXES = frozenset(
    {
        ".pdf",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".tif",
        ".tiff",
        ".avif",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".doc",
        ".docx",
        ".odt",
        ".xls",
        ".xlsx",
        ".ods",
        ".ppt",
        ".pptx",
        ".zip",
        ".gz",
        ".tgz",
        ".7z",
        ".rar",
        ".jar",
        ".war",
        ".nupkg",
        ".snupkg",
        ".wasm",
        ".mp3",
        ".wav",
        ".ogg",
        ".mp4",
        ".webm",
        ".mov",
        ".sqlite",
        ".sqlite3",
    }
)
BINARY_SIGNATURES = (
    b"\x89PNG\r\n\x1a\n",
    b"GIF87a",
    b"GIF89a",
    b"\xff\xd8\xff",
    b"PK\x03\x04",
    b"\x1f\x8b",
    b"7z\xbc\xaf\x27\x1c",
    b"Rar!\x1a\x07",
    b"\x7fELF",
)
# A PDF's header is printable ASCII, so a text file could start with it. Only a file
# that also carries the end-of-file marker near its end counts as a PDF.
_PDF_HEADER = b"%PDF-"
_PDF_TRAILER = b"%%EOF"
_PDF_TRAILER_WINDOW = 1024


def is_binary_content(name: str, data: bytes) -> bool:
    """Whether a file's bytes are binary: a NUL byte, a known binary signature at the
    start (a PDF header needs its trailer too), or an extension that only names binary
    formats."""
    if b"\x00" in data or data.startswith(BINARY_SIGNATURES):
        return True
    if data.startswith(_PDF_HEADER) and _PDF_TRAILER in data[-_PDF_TRAILER_WINDOW:]:
        return True
    return Path(name).suffix.lower() in BINARY_ONLY_SUFFIXES


def inventory_file(path: Path, root: Path) -> FileInventory:
    data = path.read_bytes()
    is_binary = is_binary_content(path.name, data)
    if is_binary:
        return FileInventory(
            path=path.relative_to(root).as_posix(),
            language=detect_language(path.name),
            loc=0,
            blank_lines=0,
            total_lines=0,
            bytes=len(data),
            is_binary=True,
        )
    text = data.decode("utf-8", errors="replace")
    lines = text.splitlines()
    blank_lines = sum(not line.strip() for line in lines)
    return FileInventory(
        path=path.relative_to(root).as_posix(),
        language=detect_language(path.name),
        loc=len(lines) - blank_lines,
        blank_lines=blank_lines,
        total_lines=len(lines),
        bytes=len(data),
    )


def inventory_dict(item: FileInventory) -> dict[str, object]:
    return asdict(item)
