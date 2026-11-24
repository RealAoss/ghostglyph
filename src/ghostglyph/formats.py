"""Output formats. Every format produces ASCII-only text."""

from __future__ import annotations

import json
from urllib.parse import quote

from ._version import __version__
from .chars import safe_text, unicode_version
from .rules import RULES

HOMEPAGE = "https://github.com/RealAoss/ghostglyph"

_SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}
_GITHUB_COMMAND = {"error": "error", "warning": "warning", "info": "notice"}


def _path(finding) -> str:
    return finding.filename or "<text>"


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
                    "artifactLocation": {"uri": quote(_path(f))},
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


def format_github(findings) -> str:
    """GitHub Actions workflow commands, one annotation per finding."""
    lines = []
    for f in findings:
        title = _escape_property(f"{f.rule} {f.name}")
        path = _escape_property(safe_text(_path(f)))
        lines.append(
            f"::{_GITHUB_COMMAND[f.severity]} file={path},line={f.line},"
            f"col={f.column},title={title}::{_escape_data(f.full_message)}")
    return "\n".join(lines)
