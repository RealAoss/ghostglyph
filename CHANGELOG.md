# Changelog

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
