"""File discovery: recursion, ignore patterns, binary and size checks."""

from __future__ import annotations

import codecs
import os
from fnmatch import fnmatchcase

from .scanner import Finding, scan_bytes

IGNORE_FILE = ".ghostglyphignore"
DEFAULT_MAX_SIZE = 2 * 1024 * 1024
SKIP_DIRS = frozenset({".git", ".hg", ".svn", "__pycache__"})

_TEXT_BOMS = (
    codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE,
    codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE,
)


def is_binary(data: bytes) -> bool:
    """A file is treated as binary if it has a NUL byte in its first 8192
    bytes and does not start with a UTF-16 or UTF-32 byte order mark."""
    if data.startswith(_TEXT_BOMS):
        return False
    return b"\x00" in data[:8192]


def parse_ignore_lines(lines) -> list[str]:
    patterns = []
    for line in lines:
        line = line.strip()
        if line and not line.startswith("#"):
            patterns.append(line.replace("\\", "/"))
    return patterns


def load_ignore_file(path: str) -> list[str]:
    """Read ignore patterns from ``path``; a missing file gives no patterns."""
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return parse_ignore_lines(handle)
    except OSError:
        return []


def is_ignored(rel_path: str, is_dir: bool, patterns) -> bool:
    """Match a relative path (``/`` separators) against ignore patterns.

    The syntax is a small subset of gitignore:

    * a pattern without ``/`` matches any single path component
      (``*.min.js``, ``vendor``);
    * a pattern containing ``/`` (other than a trailing one) is anchored:
      it is matched against the path from the scan root and against each
      of its leading directories (``docs/legacy``, ``/build``);
    * a trailing ``/`` restricts the pattern to directories;
    * ``*``, ``?`` and ``[...]`` work as in :mod:`fnmatch` (``*`` also
      matches ``/``); there is no negation.
    """
    parts = [part for part in rel_path.split("/") if part not in ("", ".")]
    if not parts:
        return False
    for raw in patterns:
        dir_only = raw.endswith("/")
        # A leading "/" anchors the pattern to the scan root, like any other
        # slash that is not at the end.
        anchored = "/" in raw.rstrip("/")
        pattern = raw.strip("/")
        if not pattern:
            continue
        if anchored:
            for count in range(1, len(parts) + 1):
                if count == len(parts) and dir_only and not is_dir:
                    break
                if fnmatchcase("/".join(parts[:count]), pattern):
                    return True
        else:
            candidates = parts if (is_dir or not dir_only) else parts[:-1]
            if any(fnmatchcase(part, pattern) for part in candidates):
                return True
    return False


def display_path(path: str) -> str:
    """Normalised path with forward slashes, used in all output."""
    return os.path.normpath(path).replace(os.sep, "/")


def iter_files(root: str, patterns=()):
    """Yield the files to scan under ``root`` (a file or a directory).

    Directories are walked recursively without following symlinks.
    Version-control directories and ``__pycache__`` are skipped. Patterns
    from ``patterns`` and from a ``.ghostglyphignore`` in ``root`` apply.
    """
    patterns = list(patterns)
    if not os.path.isdir(root):
        rel = display_path(root)
        if not os.path.isabs(root) and is_ignored(rel, False, patterns):
            return
        if is_ignored(os.path.basename(root), False, patterns):
            return
        yield root
        return
    patterns += load_ignore_file(os.path.join(root, IGNORE_FILE))
    # For a relative root, a path is also matched as written from the current
    # directory, as a single file is: with "sub/deep" ignored, scanning "sub"
    # skips sub/deep just as scanning "sub/deep/b.py" does.
    outer = "" if os.path.isabs(root) else display_path(root)
    outer = "" if outer == "." else outer + "/"

    def ignored(rel: str, is_dir: bool) -> bool:
        return is_ignored(rel, is_dir, patterns) or bool(outer and is_ignored(outer + rel, is_dir, patterns))

    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        prefix = "" if rel_dir == "." else rel_dir + "/"
        dirnames[:] = sorted(
            name for name in dirnames
            if name not in SKIP_DIRS
            and not ignored(prefix + name, True)
        )
        for name in sorted(filenames):
            if not ignored(prefix + name, False):
                yield os.path.join(dirpath, name)


def read_for_scan(path: str, max_size: int = DEFAULT_MAX_SIZE):
    """Read a file. Returns ``(data, None)`` or ``(None, reason)`` when the
    file is skipped (``"large"`` or ``"binary"``). Raises ``OSError`` when it
    cannot be read."""
    if max_size and os.path.getsize(path) > max_size:
        return None, "large"
    with open(path, "rb") as handle:
        data = handle.read()
    if is_binary(data):
        return None, "binary"
    return data, None


def scan_path(path, *, profile: str = "auto", select=None, ignore=None,
              min_severity: str = "warning", inline_ignore: bool = True,
              max_size: int = DEFAULT_MAX_SIZE) -> list[Finding]:
    """Scan a file, or every text file under a directory.

    Binary files and files larger than ``max_size`` bytes are skipped
    silently, as are files that cannot be read. Nothing is ever written.
    """
    path = os.fspath(path)
    if not os.path.exists(path):
        raise FileNotFoundError(path)
    findings: list[Finding] = []
    for file_path in iter_files(path):
        try:
            data, reason = read_for_scan(file_path, max_size)
        except OSError:
            continue
        if reason:
            continue
        findings.extend(scan_bytes(
            data, filename=display_path(file_path), profile=profile,
            select=select, ignore=ignore, min_severity=min_severity,
            inline_ignore=inline_ignore))
    return findings
