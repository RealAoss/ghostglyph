"""ghostglyph: find invisible and deceptive Unicode in text files.

Library entry points::

    from ghostglyph import scan_text, scan_bytes, scan_path

    for finding in scan_text(source, filename="app.py"):
        print(finding.line, finding.column, finding.rule, finding.rendering)

Scanning never modifies anything. Results depend on the Unicode version of
the running Python (``unicodedata.unidata_version``).
"""

from ._version import __version__
from .files import scan_path
from .rules import RULES, Rule
from .scanner import (
    Finding,
    decode_bytes,
    profile_for,
    scan_bytes,
    scan_text,
    strip_text,
)

__all__ = [
    "__version__",
    "Finding",
    "Rule",
    "RULES",
    "scan_text",
    "scan_bytes",
    "scan_path",
    "strip_text",
    "decode_bytes",
    "profile_for",
]
