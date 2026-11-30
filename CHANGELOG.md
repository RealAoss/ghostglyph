# Changelog

## 0.1.3 - 2026-11-30

Bug fixes.

- SARIF output gives an absolute path as a `file:` URI
  (`file:///C:/work/...`). The drive colon was percent-encoded
  (`C%3A/work/...`), so SARIF viewers could not open the file. Relative
  Windows paths now use forward slashes.
- Ignore patterns apply the same way whether you scan a file or a folder
  above it. With `sub/deep` in `.ghostglyphignore`, `ghostglyph sub` scanned
  `sub/deep` although `ghostglyph sub/deep/b.py` skipped it.
- A browser demo: https://realaoss.github.io/ghostglyph/demo/
- Package metadata lists Python 3.10 to 3.14; CI tests all five.

## 0.1.2 - 2026-11-30

Published on PyPI: `pip install ghostglyph`. No code changes; this release adds the
workflow that builds the package and uploads it from GitHub releases.

## 0.1.1 - 2026-11-29

Bug fixes.

- `--strip-out` no longer crashes with `UnicodeEncodeError` on a lone
  surrogate (for example in a UTF-16 file) when GG054 was suppressed or
  ignored: lone surrogates and invalid bytes are now always dropped. The
  output is fully encoded before the file is created, so a failure can no
  longer leave an empty file behind.
- A leading `/` in an ignore pattern (`/build`) now anchors it to the scan
  root instead of being discarded, as documented for patterns with a slash.
- `--exclude` patterns are parsed like `.ghostglyphignore` lines;
  backslashes (`docs\legacy`) now work.
- `--format github` keeps non-ASCII letters in the `file=` path, so
  annotations attach to files such as `docs/<Hebrew name>.md`. Only
  invisible, bidi and other suspicious characters in a path are written as
  `<U+XXXX>`; messages are unchanged.
- A UTF-8 byte order mark at the start of a file no longer counts as a
  column: line 1 columns are the same with and without it.
- Inline suppression: `ghostglyph: ignore [GG051]` (space before the
  bracket) now suppresses only the listed rules, and `ghostglyph: ignored`,
  `ghostglyph: ignore-later` or an unclosed list no longer suppress every
  rule on the line.

## 0.1.0 - 2026-11-24

First version.

- Rules GG001 to GG071: bidirectional controls, tag characters,
  variation-selector runs, zero-width and invisible characters, unusual
  whitespace, control characters, private-use, noncharacter and unassigned
  code points, invalid UTF-8, homoglyphs and mixed scripts in identifiers,
  compatibility look-alikes, deceptive hostnames and punycode labels.
- Profiles `code`, `prose` and `prompt`, chosen by file name and
  overridable.
- Library API: `scan_text`, `scan_bytes`, `scan_path`, `strip_text`,
  `Finding`.
- Command line: recursive scanning, `.ghostglyphignore`, inline suppression
  comments, output as text, JSON, SARIF 2.1.0 or GitHub Actions
  annotations, `--severity`, `--select`, `--ignore`, `--stdin`,
  `--strip-out`, `--explain`, `--list-rules`.
- `pre-commit` hook definition.
- Development corpus and runner in `bench/`.
- Blind corpus of 111 legitimate multilingual samples (`bench/blind.py`), written
  without access to the code and run once: no false positives at the default
  threshold. Detection on independently written attack samples is not measured.
