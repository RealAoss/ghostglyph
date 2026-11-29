"""Library API: Finding, scan_text, scan_bytes, scan_path, strip_text."""

import os
import re
import tempfile
import unicodedata
import unittest

import ghostglyph
from ghostglyph import (
    Finding,
    profile_for,
    scan_bytes,
    scan_path,
    scan_text,
    strip_text,
)
from ghostglyph.chars import render, render_cp, safe_text
from ghostglyph.confusables import TO_LATIN


def tags(message):
    return "".join(chr(0xE0000 + ord(c)) for c in message)


class FindingTests(unittest.TestCase):
    def test_fields(self):
        text = "ab\ncd\u200be"
        (finding,) = scan_text(text, filename="x.py")
        self.assertIsInstance(finding, Finding)
        self.assertEqual(finding.rule, "GG030")
        self.assertEqual(finding.name, "zero-width")
        self.assertEqual(finding.severity, "error")
        self.assertEqual((finding.line, finding.column), (2, 3))
        self.assertEqual(finding.codepoints, (0x200B,))
        self.assertEqual(finding.rendering, "<U+200B ZWSP>")
        self.assertEqual(finding.filename, "x.py")
        self.assertEqual((finding.offset, finding.length), (5, 1))
        self.assertEqual(text[finding.offset], "\u200b")

    def test_columns_count_code_points(self):
        (finding,) = scan_text("\U0001F600\U0001F600 a\u200bb")
        self.assertEqual(finding.column, 5)

    def test_to_dict(self):
        (finding,) = scan_text("x\u202e", filename="a.py")
        data = finding.to_dict()
        self.assertEqual(data["codepoints"], ["U+202E"])
        self.assertEqual(data["rendering"], "<U+202E RLO>")
        self.assertEqual(data["rule"], "GG001")
        self.assertEqual(data["line"], 1)
        self.assertEqual(data["column"], 2)

    def test_output_fields_never_contain_raw_characters(self):
        samples = [
            "a\u202eb", "a" + tags("hi"), "a\ufe01\ufe02", "p\u0430ypal",
            "a\u200bb", "x\u00a0y", "\x1b[0m", "\ue000", "\ud800",
            "https://g\u043e\u043egle.com", "\uff45\uff56\uff41\uff4c",
            "\u0430\u0440\u0440\u04cf\u0435.com", "a\u3164b", "a\u00adb",
            "xn" + "--" + "p\u0430ypal".encode("punycode").decode(),
        ]
        for sample in samples:
            findings = scan_text(sample, min_severity="info")
            self.assertTrue(findings, ascii(sample))
            for finding in findings:
                with self.subTest(sample=ascii(sample), rule=finding.rule):
                    self.assertTrue(finding.message.isascii())
                    self.assertTrue(finding.rendering.isascii())
                    self.assertTrue(finding.message.isprintable())
                    self.assertTrue(finding.rendering.isprintable())

    def test_findings_are_sorted(self):
        findings = scan_text("b\u200bb\na\u00a0\u200ba\n\u202e",
                             min_severity="info")
        keys = [(f.line, f.column) for f in findings]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(keys), 4)


class RenderingTests(unittest.TestCase):
    def test_render_cp(self):
        self.assertEqual(render_cp(0x202E), "<U+202E RLO>")
        self.assertEqual(render_cp(0x200D), "<U+200D ZWJ>")
        self.assertEqual(render_cp(0x0430),
                         "<U+0430 CYRILLIC SMALL LETTER A>")
        self.assertEqual(render_cp(0xE000), "<U+E000 PRIVATE USE>")
        self.assertEqual(render_cp(0xFFFF), "<U+FFFF NONCHARACTER>")
        self.assertEqual(render_cp(0x0001), "<U+0001 CONTROL>")
        self.assertEqual(render_cp(0xE0041),
                         "<U+E0041 TAG LATIN CAPITAL LETTER A>")

    def test_render_truncates_long_runs(self):
        shown = render([0x200B] * 20)
        self.assertEqual(shown.count("<U+200B ZWSP>"), 8)
        self.assertTrue(shown.endswith("...(+12 more)"))

    def test_safe_text(self):
        self.assertEqual(safe_text("a\u0430\u200b\n~"),
                         "a<U+0430><U+200B><U+000A>~")


class ConfusablesTableTests(unittest.TestCase):
    def test_keys_are_cyrillic_or_greek_and_values_ascii_letters(self):
        self.assertGreater(len(TO_LATIN), 50)
        for key, value in TO_LATIN.items():
            with self.subTest(key=f"U+{ord(key):04X}"):
                self.assertEqual(len(key), 1)
                self.assertTrue(unicodedata.name(key).startswith(
                    ("CYRILLIC", "GREEK")))
                self.assertTrue(value.isascii() and value.isalpha())
                self.assertEqual(key.isupper(), value.isupper())

    def test_source_comments_match_unicode_names(self):
        path = os.path.join(os.path.dirname(ghostglyph.__file__),
                            "confusables.py")
        with open(path, encoding="ascii") as handle:
            source = handle.read()
        entries = re.findall(
            r'"\\u([0-9a-f]{4})": "([A-Za-z])",\s+# (.+)', source)
        self.assertEqual(len(entries), len(TO_LATIN))
        for code, value, comment in entries:
            ch = chr(int(code, 16))
            with self.subTest(code=code):
                self.assertEqual(unicodedata.name(ch), comment.strip())
                self.assertEqual(TO_LATIN[ch], value)


class OptionTests(unittest.TestCase):
    TEXT = "p\u0430ypal\u200b = 'x\u00a0y'\n"

    def test_default_threshold_is_warning(self):
        text = "\u0394x = 1"
        self.assertEqual(scan_text(text), [])
        self.assertEqual(len(scan_text(text, min_severity="info")), 1)

    def test_error_threshold(self):
        rules = [f.rule for f in scan_text(self.TEXT, min_severity="error")]
        self.assertEqual(rules, ["GG060"])

    def test_select(self):
        rules = [f.rule for f in scan_text(self.TEXT, select=["GG030"])]
        self.assertEqual(rules, ["GG030"])
        rules = [f.rule for f in scan_text(self.TEXT, select="GG03,GG040")]
        self.assertEqual(rules, ["GG030", "GG040"])
        rules = [f.rule for f in scan_text(self.TEXT,
                                           select=["zero-width"])]
        self.assertEqual(rules, ["GG030"])

    def test_ignore(self):
        rules = [f.rule for f in scan_text(self.TEXT,
                                           ignore=["GG030", "GG040"])]
        self.assertEqual(rules, ["GG060"])

    def test_unknown_selector_profile_and_severity(self):
        with self.assertRaises(ValueError):
            scan_text("a", select=["NOPE"])
        with self.assertRaises(ValueError):
            scan_text("a", profile="poetry")
        with self.assertRaises(ValueError):
            scan_text("a", min_severity="fatal")
        with self.assertRaises(TypeError):
            scan_text(b"a")

    def test_inline_suppression(self):
        line = "x = 'a\u200bb'  # ghostglyph: ignore[GG030]\n"
        self.assertEqual(scan_text(line), [])
        self.assertEqual(len(scan_text(line, inline_ignore=False)), 1)
        by_name = "x = 'a\u200bb'  # ghostglyph: ignore[zero-width]\n"
        self.assertEqual(scan_text(by_name), [])
        bare = "x = 'a\u200bb\u00a0'  // ghostglyph: ignore\n"
        self.assertEqual(scan_text(bare), [])
        several = "x = 'a\u200bb\u00a0'  # ghostglyph: ignore[GG030, GG040]"
        self.assertEqual(scan_text(several), [])

    def test_suppression_is_per_rule_and_per_line(self):
        other = "x = 'a\u200bb'  # ghostglyph: ignore[GG040]\n"
        self.assertEqual([f.rule for f in scan_text(other)], ["GG030"])
        two = "# ghostglyph: ignore[GG030]\nx = 'a\u200bb'\n"
        self.assertEqual([f.line for f in scan_text(two)], [2])

    def test_suppression_syntax_is_strict(self):
        # Regression (0.1.1): "ignore [GG051]" and "ignored-later" were read
        # as a bare "ignore" that silences every rule.
        bad = "x = 1" + chr(0x202E) + "  # "
        cases = {
            "ghostglyph: ignore [GG051]": ["GG001"],
            "ghostglyph: ignore  [GG051, GG030]": ["GG001"],
            "ghostglyph: ignore [GG001]": [],
            "ghostglyph:ignore [bidi-unbalanced]": [],
            "ghostglyph: ignored-later": ["GG001"],
            "ghostglyph: ignored": ["GG001"],
            "ghostglyph: ignore-next-line": ["GG001"],
            "ghostglyph: ignores": ["GG001"],
            "ghostglyph: ignore [GG001": ["GG001"],
            "ghostglyph: ignore": [],
            "ghostglyph: ignore.": [],
            "ghostglyph: ignore -- reviewed": [],
            "ghostglyph: ignore[GG001]": [],
        }
        for comment, expected in cases.items():
            with self.subTest(comment=comment):
                self.assertEqual(
                    [f.rule for f in scan_text(bad + comment,
                                               filename="a.py")],
                    expected)


class ProfileTests(unittest.TestCase):
    def test_profile_for(self):
        cases = {
            "main.py": "code", "src/app.JS": "code", "config.yaml": "code",
            "Makefile": "code", "data.json": "code", ".env": "code",
            "README.md": "prose", "notes.txt": "prose", "docs/a.rst": "prose",
            "LICENSE": "prose", "messages.po": "prose",
            "CLAUDE.md": "prompt", "AGENTS.md": "prompt",
            "x/prompts/system.md": "prompt", "task.prompt": "prompt",
            ".cursorrules": "prompt", "rules/base.mdc": "prompt",
            ".github/copilot-instructions.md": "prompt",
            "C:\\repo\\prompts\\a.txt": "prompt",
            None: "code", "": "code",
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(profile_for(name), expected)

    def test_auto_profile_uses_filename(self):
        text = "Bonjour\u00a0!"
        self.assertEqual(scan_text(text, filename="a.md"), [])
        self.assertEqual(len(scan_text(text, filename="a.py")), 1)
        self.assertEqual(len(scan_text(text)), 1)
        self.assertEqual(
            len(scan_text(text, filename="a.md", profile="code")), 1)


class BytesTests(unittest.TestCase):
    def test_invalid_utf8_is_reported_not_raised(self):
        findings = scan_bytes(b"ok \xff\xfe then \xc3\x28\n")
        self.assertEqual([f.rule for f in findings], ["GG054", "GG054"])
        self.assertEqual(findings[0].rendering,
                         "<invalid byte 0xFF><invalid byte 0xFE>")
        self.assertEqual(findings[0].column, 4)
        self.assertEqual(findings[1].rendering, "<invalid byte 0xC3>")

    def test_encoded_surrogate_and_overlong_forms(self):
        for data in (b"a\xed\xa0\x80b", b"a\xc0\xafb", b"\x80", b"a\xe2\x82"):
            with self.subTest(data=data):
                findings = scan_bytes(data)
                self.assertTrue(findings)
                self.assertEqual({f.rule for f in findings}, {"GG054"})

    def test_many_invalid_sequences_are_capped(self):
        data = b"\n".join(b"caf\xe9" for _ in range(25))
        findings = scan_bytes(data)
        self.assertEqual(len(findings), 11)
        self.assertIn("15 more invalid sequences", findings[-1].message)

    def test_valid_utf8_and_bom(self):
        self.assertEqual(scan_bytes("\ufeffcaf\u00e9\n".encode("utf-8")), [])
        self.assertEqual(scan_bytes(b""), [])

    def test_bom_does_not_shift_columns(self):
        # Regression (0.1.1): with a UTF-8 BOM every line-1 column was one
        # too high.
        bom, rlo, zwsp = chr(0xFEFF), chr(0x202E), chr(0x200B)
        text = "x = 1" + rlo + "\na" + zwsp + "b\n"

        def where(findings):
            return [(f.rule, f.line, f.column) for f in findings]

        expected = [("GG001", 1, 6), ("GG030", 2, 2)]
        self.assertEqual(where(scan_bytes(text.encode("utf-8"))), expected)
        self.assertEqual(where(scan_bytes(b"\xef\xbb\xbf"
                                          + text.encode("utf-8"))), expected)
        self.assertEqual(where(scan_bytes(text.encode("utf-16"))), expected)
        self.assertEqual(where(scan_text(bom + text)), expected)
        # Offsets still index the text as given, so strip_text works.
        findings = scan_text(bom + text)
        self.assertEqual(strip_text(bom + text, findings),
                         bom + "x = 1\nab\n")
        # A zero-width character right after the BOM is in column 1.
        (finding,) = scan_text(bom + zwsp + "a")
        self.assertEqual((finding.line, finding.column), (1, 1))

    def test_utf16_with_bom_is_decoded(self):
        data = "a\u200bb = 1\n".encode("utf-16")
        (finding,) = scan_bytes(data)
        self.assertEqual((finding.rule, finding.column), ("GG030", 2))
        self.assertEqual(scan_bytes("plain\n".encode("utf-16")), [])

    def test_arbitrary_bytes_never_raise(self):
        blob = bytes(range(256)) * 3
        findings = scan_bytes(blob, min_severity="info")
        self.assertTrue(findings)
        self.assertIsInstance(scan_bytes(b"\xff\xfe\x00"), list)
        self.assertIsInstance(scan_bytes(b"\xff\xfe\x00\x00\x01"), list)

    def test_filename_and_profile(self):
        data = "Bonjour\u00a0!".encode("utf-8")
        self.assertEqual(scan_bytes(data, filename="a.md"), [])
        (finding,) = scan_bytes(data, filename="a.py")
        self.assertEqual(finding.filename, "a.py")


class PathTests(unittest.TestCase):
    def test_scan_file_and_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "pkg"))
            os.makedirs(os.path.join(tmp, ".git"))
            bad = os.path.join(tmp, "pkg", "bad.py")
            with open(bad, "w", encoding="utf-8") as handle:
                handle.write("p\u0430ypal = 1\n")
            with open(os.path.join(tmp, "ok.py"), "w",
                      encoding="utf-8") as handle:
                handle.write("x = 1\n")
            with open(os.path.join(tmp, ".git", "config"), "w",
                      encoding="utf-8") as handle:
                handle.write("a\u200bb\n")
            with open(os.path.join(tmp, "blob.bin"), "wb") as handle:
                handle.write(b"\x00\x01\xe2\x80\x8b")
            with open(bad, "rb") as handle:
                before = handle.read()

            (finding,) = scan_path(bad)
            self.assertEqual(finding.rule, "GG060")
            self.assertTrue(finding.filename.endswith("pkg/bad.py"))

            findings = scan_path(tmp)
            self.assertEqual([f.rule for f in findings], ["GG060"])

            self.assertEqual(scan_path(os.path.join(tmp, "blob.bin")), [])
            self.assertEqual(scan_path(bad, max_size=3), [])
            with open(bad, "rb") as handle:
                self.assertEqual(handle.read(), before)

    def test_missing_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                scan_path(os.path.join(tmp, "nope.txt"))

    def test_accepts_pathlike(self):
        import pathlib
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "a.py"
            path.write_text("a\u200bb\n", encoding="utf-8")
            self.assertEqual(len(scan_path(path)), 1)


class StripTests(unittest.TestCase):
    def test_removes_and_replaces(self):
        text = ("pay\u200bpal\u00a0= 'a" + tags("hi") + "'\u202e\n"
                "x\u2028y\x1b\n")
        findings = scan_text(text, min_severity="info")
        self.assertEqual(strip_text(text, findings),
                         "paypal = 'a'\nx\ny\n")

    def test_leaves_homoglyphs_and_legitimate_text(self):
        text = "p\u0430ypal \u0645\u06cc\u200c\u062e\u0648 \u00e9\n"
        findings = scan_text(text)
        self.assertEqual(strip_text(text, findings), text)

    def test_only_reported_findings_are_touched(self):
        text = "a\u200bb\u00a0c"
        findings = scan_text(text, select=["GG030"])
        self.assertEqual(strip_text(text, findings), "ab\u00a0c")
        self.assertEqual(strip_text(text, []), text)

    def test_result_is_clean(self):
        text = "a\u200b\u200c\u200d\u2060b \ufe00\ufe01 \u00ad \u3164\n"
        cleaned = strip_text(text, scan_text(text, min_severity="info"))
        self.assertEqual(scan_text(cleaned, min_severity="info"), [])
        self.assertTrue(cleaned.isascii())


if __name__ == "__main__":
    unittest.main()
