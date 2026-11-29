"""Command line interface."""

from __future__ import annotations

import argparse
import os
import sys

from ._version import __version__
from .chars import safe_text, unicode_version
from .files import (
    DEFAULT_MAX_SIZE,
    IGNORE_FILE,
    display_path,
    iter_files,
    load_ignore_file,
    parse_ignore_lines,
    read_for_scan,
)
from .formats import (
    format_github,
    format_json,
    format_sarif,
    format_text,
    summary,
)
from .rules import PROFILES, RULES, SEVERITIES, find_rule, resolve_selectors
from .scanner import decode_bytes, scan_bytes, strip_report

EXIT_CLEAN, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ghostglyph",
        description="Find invisible and deceptive Unicode in source code, "
                    "documentation, configuration and prompt files. "
                    "Read-only: files are never modified.",
    )
    parser.add_argument("paths", nargs="*",
                        help="files or directories to scan (default: .)")
    parser.add_argument("--stdin", action="store_true",
                        help="read the text to scan from standard input")
    parser.add_argument("--stdin-filename", metavar="NAME",
                        help="file name to report (and to pick a profile "
                             "from) with --stdin")
    parser.add_argument("--format", choices=("text", "json", "sarif",
                                             "github"),
                        default="text", help="output format (default: text)")
    parser.add_argument("--severity", choices=SEVERITIES, default="warning",
                        help="lowest severity to report and to fail on "
                             "(default: warning)")
    parser.add_argument("--select", action="append", metavar="RULES",
                        help="only run these rules (comma separated IDs, ID "
                             "prefixes or names)")
    parser.add_argument("--ignore", action="append", metavar="RULES",
                        help="do not run these rules")
    parser.add_argument("--profile", choices=("auto",) + PROFILES,
                        default="auto",
                        help="rule profile; auto picks by file extension "
                             "(default: auto)")
    parser.add_argument("--exclude", action="append", metavar="PATTERN",
                        default=[], help="extra ignore pattern, same syntax "
                                         f"as {IGNORE_FILE}")
    parser.add_argument("--max-size", type=int, default=DEFAULT_MAX_SIZE,
                        metavar="BYTES",
                        help="skip files larger than this "
                             f"(default: {DEFAULT_MAX_SIZE})")
    parser.add_argument("--no-inline-ignore", action="store_true",
                        help="do not honour 'ghostglyph: ignore[...]' "
                             "comments")
    parser.add_argument("--show-skipped", action="store_true",
                        help="list skipped files on standard error")
    parser.add_argument("--strip-out", metavar="FILE",
                        help="write a cleaned copy of the single input to "
                             "FILE; refuses to overwrite an existing file")
    parser.add_argument("--exit-zero", action="store_true",
                        help="always exit with status 0 unless an error "
                             "occurs")
    parser.add_argument("--explain", metavar="RULE",
                        help="describe one rule and exit")
    parser.add_argument("--list-rules", action="store_true",
                        help="list all rules and exit")
    parser.add_argument("--version", action="version",
                        version=f"ghostglyph {__version__} "
                                f"(Unicode {unicode_version()})")
    return parser


def _list_rules() -> str:
    lines = []
    for rule in RULES.values():
        lines.append(f"{rule.id}  {rule.severity:<7}  {rule.name}")
        lines.append(f"       {rule.summary}")
    return "\n".join(lines)


def _explain(rule) -> str:
    return (f"{rule.id} {rule.name}\n"
            f"Highest severity: {rule.severity}\n\n"
            f"{rule.summary}\n\n{rule.details}")


def _error(message: str) -> int:
    print(f"ghostglyph: error: {message}", file=sys.stderr)
    return EXIT_ERROR


def _print_output(output: str) -> None:
    """Print a report. Only ``--format github`` can contain non-ASCII (real
    file names); if standard output cannot encode it, write UTF-8 bytes,
    which is what the GitHub Actions runner reads."""
    try:
        print(output)
    except UnicodeEncodeError:
        buffer = getattr(sys.stdout, "buffer", None)
        if buffer is None:
            print(output.encode("ascii", "backslashreplace").decode("ascii"))
            return
        sys.stdout.flush()
        buffer.write((output + "\n").encode("utf-8", "backslashreplace"))
        buffer.flush()


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        print(_list_rules())
        return EXIT_CLEAN
    if args.explain:
        rule = find_rule(args.explain)
        if rule is None:
            return _error(f"unknown rule: {safe_text(args.explain)}")
        print(_explain(rule))
        return EXIT_CLEAN

    try:
        select = resolve_selectors(args.select) if args.select else None
        ignore = resolve_selectors(args.ignore) if args.ignore else None
    except ValueError as exc:
        return _error(str(exc))

    if args.stdin and args.paths:
        return _error("--stdin cannot be combined with paths")
    if args.strip_out and not args.stdin:
        if len(args.paths) != 1 or os.path.isdir(args.paths[0]):
            return _error("--strip-out needs exactly one input file "
                          "(or --stdin)")
    if args.strip_out and os.path.lexists(args.strip_out):
        return _error("refusing to overwrite existing file: "
                      + safe_text(args.strip_out))

    options = dict(profile=args.profile, select=select, ignore=ignore,
                   min_severity=args.severity,
                   inline_ignore=not args.no_inline_ignore)

    findings = []
    scanned = 0
    skipped: list[tuple[str, str]] = []
    had_error = False
    strip_source = None  # (text, findings) of the single input

    if args.stdin:
        data = sys.stdin.buffer.read()
        name = args.stdin_filename or "<stdin>"
        result = scan_bytes(data, filename=name, **options)
        findings.extend(result)
        scanned = 1
        strip_source = (decode_bytes(data)[0], result)
    else:
        # --exclude takes the same syntax as an ignore-file line, so it goes
        # through the same parsing (backslashes become slashes).
        patterns = (load_ignore_file(IGNORE_FILE)
                    + parse_ignore_lines(args.exclude))
        for root in args.paths or ["."]:
            if not os.path.exists(root):
                _error(f"no such file or directory: {safe_text(root)}")
                had_error = True
                continue
            for path in iter_files(root, patterns):
                shown = display_path(path)
                try:
                    data, reason = read_for_scan(path, args.max_size)
                except OSError as exc:
                    _error(f"cannot read {safe_text(shown)}: "
                           f"{exc.strerror or exc}")
                    had_error = True
                    continue
                if reason:
                    skipped.append((shown, reason))
                    continue
                result = scan_bytes(data, filename=shown, **options)
                findings.extend(result)
                scanned += 1
                if args.strip_out:
                    strip_source = (decode_bytes(data)[0], result)

    if args.format == "json":
        output = format_json(findings, scanned, len(skipped))
    elif args.format == "sarif":
        output = format_sarif(findings)
    elif args.format == "github":
        output = format_github(findings)
    else:
        output = format_text(findings)
    if output:
        _print_output(output)

    if args.show_skipped:
        for shown, reason in skipped:
            print(f"ghostglyph: skipped ({reason}): {safe_text(shown)}",
                  file=sys.stderr)
    if args.format == "text":
        counts = summary(findings)
        print(f"ghostglyph: {len(findings)} finding(s) "
              f"({counts['error']} error, {counts['warning']} warning, "
              f"{counts['info']} info) in {scanned} file(s) scanned, "
              f"{len(skipped)} skipped", file=sys.stderr)

    if args.strip_out:
        if strip_source is None:
            _error("--strip-out: the input was skipped or could not be "
                   "read; nothing written")
            had_error = True
        else:
            text, result = strip_source
            cleaned, removed, replaced, untouched = strip_report(text, result)
            # Encode before the file exists, so that a failure can never
            # leave an empty or partial output file behind.
            try:
                payload = cleaned.encode("utf-8")
            except UnicodeEncodeError as exc:
                return _error(f"--strip-out: cannot encode the cleaned text "
                              f"as UTF-8 ({safe_text(str(exc))}); nothing "
                              "written")
            try:
                with open(args.strip_out, "xb") as handle:
                    handle.write(payload)
            except FileExistsError:
                return _error("refusing to overwrite existing file: "
                              + safe_text(args.strip_out))
            except OSError as exc:
                return _error(f"cannot write {safe_text(args.strip_out)}: "
                              f"{exc.strerror or exc}")
            print(f"ghostglyph: wrote {safe_text(args.strip_out)} (UTF-8): "
                  f"{removed} character(s) removed, {replaced} replaced, "
                  f"{untouched} finding(s) left for manual review",
                  file=sys.stderr)

    if had_error:
        return EXIT_ERROR
    if findings and not args.exit_zero:
        return EXIT_FINDINGS
    return EXIT_CLEAN


if __name__ == "__main__":
    sys.exit(main())
