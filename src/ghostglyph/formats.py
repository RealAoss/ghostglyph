"""Output formats.

Every format produces ASCII-only text, except that ``--format github``
keeps non-ASCII letters in the ``file=`` path so that GitHub can attach the
annotation to the file.
"""

from __future__ import annotations

import json
import unicodedata
from pathlib import PurePosixPath, PureWindowsPath
from urllib.parse import quote

from ._version import __version__
from .chars import (
    INVISIBLE_FILLERS,
    is_variation_selector,
    safe_text,
    unicode_version,
)
from .rules import RULES

HOMEPAGE = "https://github.com/RealAoss/ghostglyph"

_SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}
_GITHUB_COMMAND = {"error": "error", "warning": "warning", "info": "notice"}


def _path(finding) -> str:
    return finding.filename or "<text>"


def _sarif_uri(path: str) -> str:
    """A relative path as a relative URI; an absolute one as a file: URI.

    Quoting ``C:/x`` as a relative reference gave ``C%3A/x``, which SARIF
    viewers cannot resolve.
    """
    pure = PureWindowsPath(path) if ("\\" in path or path[1:3] == ":/") else PurePosixPath(path)
    if pure.is_absolute():
        return pure.as_uri()
    return quote(path.replace("\\", "/"))


def format_text(findings) -> str:
    lines = []
    for f in findings:
        lines.append(
            f"{safe_text(_path(f))}:{f.line}:{f.column}: {f.severity} "
            f"{f.rule} {f.name}: {f.full_message}")
    return "\n".join(lines)


def summary(findings) -> dict:
    counts = {"error": 0, "warning": 0, "info": 0}
    for f in findings:
        counts[f.severity] += 1
    return counts


def format_json(findings, files_scanned=None, files_skipped=None) -> str:
    document = {
        "tool": "ghostglyph",
        "version": __version__,
        "unicode_version": unicode_version(),
        "summary": {
            "findings": len(findings),
            **summary(findings),
            "files_scanned": files_scanned,
            "files_skipped": files_skipped,
        },
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(document, indent=2, ensure_ascii=True)


def to_sarif(findings) -> dict:
    rule_ids = sorted(RULES)
    index = {rule_id: i for i, rule_id in enumerate(rule_ids)}
    rules = []
    for rule_id in rule_ids:
        rule = RULES[rule_id]
        rules.append({
            "id": rule.id,
            "name": rule.name,
            "shortDescription": {"text": rule.summary},
            "fullDescription": {"text": rule.details},
            "help": {"text": rule.details},
            "defaultConfiguration": {"level": _SARIF_LEVEL[rule.severity]},
        })
    results = []
    for f in findings:
        results.append({
            "ruleId": f.rule,
            "ruleIndex": index[f.rule],
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f.full_message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(_path(f))},
                    "region": {
                        "startLine": f.line,
                        "startColumn": f.column,
                        "endColumn": f.column + max(f.length, 1),
                    },
                },
            }],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ghostglyph",
                    "version": __version__,
                    "informationUri": HOMEPAGE,
                    "rules": rules,
                },
            },
            "columnKind": "unicodeCodePoints",
            "results": results,
        }],
    }


def format_sarif(findings) -> str:
    return json.dumps(to_sarif(findings), indent=2, ensure_ascii=True)


def _escape_data(text: str) -> str:
    return (text.replace("%", "%25").replace("\r", "%0D")
            .replace("\n", "%0A"))


def _escape_property(text: str) -> str:
    return _escape_data(text).replace(":", "%3A").replace(",", "%2C")


def _github_path(path: str) -> str:
    """The ``file=`` value of an annotation.

    GitHub matches it against the repository's real paths, so ordinary
    characters of any script (letters, combining marks, digits, punctuation,
    symbols, the plain space) are kept as they are: ``docs/<Hebrew>.md``
    must stay attachable to that file.

    Characters that are themselves what ghostglyph warns about (bidi
    controls, zero-width and other format characters, controls, unusual
    whitespace, invisible fillers, variation selectors, tag characters,
    private-use, unassigned code points and lone surrogates) are written as
    ``<U+XXXX>`` instead. Printing them raw would let a crafted file name
    reorder or hide parts of the annotation in the log and the UI. The
    price is that such an annotation may no longer attach to its file; it
    is still shown, and the file name is reported in a readable form. This
    trade-off favours safety for a file name that is already suspicious.
    """
    out = []
    for ch in path:
        cp = ord(ch)
        visible = (
            ch == " "
            or (unicodedata.category(ch)[0] in "LMNPS"
                and cp not in INVISIBLE_FILLERS
                and not is_variation_selector(cp))
        )
        out.append(ch if visible else f"<U+{cp:04X}>")
    return "".join(out)


def format_github(findings) -> str:
    """GitHub Actions workflow commands, one annotation per finding.

    Messages are ASCII. The ``file=`` value keeps the real path (see
    :func:`_github_path`), so it may contain non-ASCII letters.
    """
    lines = []
    for f in findings:
        title = _escape_property(f"{f.rule} {f.name}")
        path = _escape_property(_github_path(_path(f)))
        lines.append(
            f"::{_GITHUB_COMMAND[f.severity]} file={path},line={f.line},"
            f"col={f.column},title={title}::{_escape_data(f.full_message)}")
    return "\n".join(lines)
