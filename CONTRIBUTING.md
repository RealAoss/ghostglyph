# Contributing

Bug reports, false positives, missed attacks and patches are welcome.

## Setup

ghostglyph has no dependencies. Clone the repository and run the tests with
any Python from 3.10 on:

```
PYTHONPATH=src python -m unittest discover -s tests -v
```

On Windows PowerShell:

```
$env:PYTHONPATH = "src"; python -m unittest discover -s tests -v
```

Tests use `unittest` only, need no network access, and create files only in
temporary directories.

## The one rule about this repository

No file in this repository may contain an invisible or deceptive character
in raw form. Write them as Python escapes (a backslash followed by `u` and
four hex digits, or `U` and eight, or `chr(0xE0041)`), or in `U+XXXX`
notation in documentation. In practice every text file here is plain ASCII,
including legitimate non-Latin sample text, and
`tests/test_repo_clean.py` enforces both that and a clean run of ghostglyph
on its own tree. This keeps reviews honest: what you see in a diff is what
is there.

The two punycode examples in `README.md` carry a suppression comment. They
are the only suppressions in the repository, and a test checks that.

## Reporting a false positive or a missed attack

Please include:

- the text, with every non-ASCII character in `U+XXXX` notation or as a
  Python escape (do not paste raw invisible characters into an issue);
- the file name or profile (`code`, `prose`, `prompt`);
- the output of `ghostglyph --version`, which includes the Unicode version
  of your Python. Results depend on it.

## Changing or adding a rule

1. Describe the rule in `src/ghostglyph/rules.py` (ID, name, highest
   severity, one-line summary, details). IDs are never reused.
2. Implement it in `src/ghostglyph/scanner.py`. Character tables go in
   `src/ghostglyph/chars.py` as integer code points.
3. Add positive and negative cases to `tests/test_rules.py`, and legitimate
   text that must stay clean to `tests/test_legit.py`. A rule that cannot be
   shown to leave ordinary multilingual text alone will not be merged at
   warning or error severity.
4. Add at least one attack sample to `bench/corpus.py`.
5. Update the rules table in `README.md` and add a line to `CHANGELOG.md`.

Messages and renderings must be printable ASCII. Use `render` and
`safe_text` from `chars.py`; never put a scanned character into a message.

The look-alike table in `src/ghostglyph/confusables.py` is intentionally
small. Add a letter only if it is hard to tell from its Latin twin in common
fonts, and put its Unicode name in the comment on the same line; a test
compares the comment with `unicodedata`.

## The bench

`python bench/run.py` prints, for the development corpus, how many attack
samples fired the rule they expect and how many legitimate samples produced
a finding at the default threshold. The corpus was written together with
the rules, so treat the numbers as a regression check.

`bench/blind.py` is reserved for a corpus written by someone who has not
read the scanner. It may be absent; `run.py` then says so and carries on.
The accepted layout is described at the top of `bench/run.py`. Do not tune
rules against the blind corpus and then report its numbers as independent.

## Style

- Standard library only, Python 3.10 compatible.
- Plain English in documentation; no emojis, no claims that are not backed
  by a test or by the bench output.
- Scanning must stay read-only. The only code path that writes a file is
  `--strip-out`, which creates a new file and never replaces one.
