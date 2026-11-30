"""Command line interface tests. Files live in temporary directories."""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from ghostglyph import RULES, __version__
from ghostglyph.cli import main

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   "src")


def tags(message):
    return "".join(chr(0xE0000 + ord(c)) for c in message)


def run(*argv, stdin=None):
    """Run the CLI in-process. Returns (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    patches = [contextlib.redirect_stdout(out),
               contextlib.redirect_stderr(err)]
    if stdin is not None:
        fake = mock.Mock()
        fake.buffer = io.BytesIO(stdin)
        patches.append(mock.patch.object(sys, "stdin", fake))
    with contextlib.ExitStack() as stack:
        for patch in patches:
            stack.enter_context(patch)
        try:
            code = main([str(arg) for arg in argv])
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


def write(path, text, encoding="utf-8"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding=encoding, newline="") as handle:
        handle.write(text)
    return path


class CliCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def path(self, *parts):
        return os.path.join(self.tmp, *parts)

    def make_tree(self):
        write(self.path("src", "pay.py"),
              "p\u0430ypal = 1\nname = 'a\u200bb'\n")
        write(self.path("docs", "notes.md"),
              "Bonjour\u00a0!\nHidden" + tags("do evil") + "\n")
        write(self.path("clean.py"), "x = 1\n")


class TextFormatTests(CliCase):
    def test_findings_and_exit_code(self):
        self.make_tree()
        code, out, err = run(self.tmp)
        self.assertEqual(code, 1)
        lines = out.splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(any(
            line.endswith("docs/notes.md:2:7: error GG010 tag-characters: "
                          "7 Unicode tag characters hide the ASCII text "
                          "\"do evil\": " + "".join(
                              f"<U+{0xE0000 + ord(c):04X} "
                              f"{name}>" for c, name in [
                                  ("d", "TAG LATIN SMALL LETTER D"),
                                  ("o", "TAG LATIN SMALL LETTER O"),
                                  (" ", "TAG SPACE"),
                                  ("e", "TAG LATIN SMALL LETTER E"),
                                  ("v", "TAG LATIN SMALL LETTER V"),
                                  ("i", "TAG LATIN SMALL LETTER I"),
                                  ("l", "TAG LATIN SMALL LETTER L")]))
            for line in lines), out)
        self.assertTrue(any("src/pay.py:1:1: error GG060" in line
                            for line in lines))
        self.assertTrue(any("src/pay.py:2:10: error GG030" in line
                            and "<U+200B ZWSP>" in line for line in lines))
        self.assertIn("3 finding(s) (3 error, 0 warning, 0 info) in 3 "
                      "file(s) scanned, 0 skipped", err)
        self.assertTrue(out.isascii())

    def test_clean_tree_exits_zero(self):
        write(self.path("a.py"), "x = 1\n")
        code, out, err = run(self.tmp)
        self.assertEqual((code, out), (0, ""))
        self.assertIn("0 finding(s)", err)

    def test_single_file_argument(self):
        self.make_tree()
        code, out, _ = run(self.path("src", "pay.py"))
        self.assertEqual(code, 1)
        self.assertEqual(len(out.splitlines()), 2)

    def test_missing_path_is_an_error(self):
        code, out, err = run(self.path("nope"))
        self.assertEqual(code, 2)
        self.assertIn("no such file or directory", err)

    def test_exit_zero(self):
        self.make_tree()
        code, out, _ = run(self.tmp, "--exit-zero")
        self.assertEqual(code, 0)
        self.assertEqual(len(out.splitlines()), 3)

    def test_files_are_not_modified(self):
        self.make_tree()
        path = self.path("src", "pay.py")
        with open(path, "rb") as handle:
            before = handle.read()
        stat_before = os.stat(path).st_mtime_ns
        run(self.tmp, "--severity", "info")
        with open(path, "rb") as handle:
            self.assertEqual(handle.read(), before)
        self.assertEqual(os.stat(path).st_mtime_ns, stat_before)
        self.assertEqual(sorted(os.listdir(self.tmp)),
                         ["clean.py", "docs", "src"])


class StructuredFormatTests(CliCase):
    def test_json(self):
        self.make_tree()
        code, out, err = run(self.tmp, "--format", "json")
        self.assertEqual(code, 1)
        self.assertTrue(out.isascii())
        document = json.loads(out)
        self.assertEqual(document["tool"], "ghostglyph")
        self.assertEqual(document["version"], __version__)
        self.assertEqual(document["summary"]["findings"], 3)
        self.assertEqual(document["summary"]["error"], 3)
        self.assertEqual(document["summary"]["files_scanned"], 3)
        self.assertEqual(len(document["findings"]), 3)
        for item in document["findings"]:
            self.assertEqual(
                set(item), {"rule", "name", "severity", "filename", "line",
                            "column", "length", "codepoints", "message",
                            "rendering"})
            self.assertIn(item["rule"], RULES)
            self.assertIsInstance(item["line"], int)
            self.assertTrue(all(cp.startswith("U+")
                                for cp in item["codepoints"]))
        tag = [i for i in document["findings"] if i["rule"] == "GG010"][0]
        self.assertTrue(tag["filename"].endswith("docs/notes.md"))
        self.assertEqual(tag["codepoints"][0], "U+E0064")
        self.assertNotIn("finding(s)", err)

    def test_json_with_no_findings_is_still_valid(self):
        write(self.path("a.py"), "x = 1\n")
        code, out, _ = run(self.tmp, "--format", "json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["findings"], [])

    def test_sarif_structure(self):
        self.make_tree()
        code, out, _ = run(self.tmp, "--format", "sarif",
                           "--severity", "info")
        self.assertEqual(code, 1)
        self.assertTrue(out.isascii())
        sarif = json.loads(out)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        self.assertEqual(len(sarif["runs"]), 1)
        run_ = sarif["runs"][0]
        driver = run_["tool"]["driver"]
        self.assertEqual(driver["name"], "ghostglyph")
        self.assertEqual(driver["version"], __version__)
        self.assertEqual([r["id"] for r in driver["rules"]], sorted(RULES))
        for rule in driver["rules"]:
            self.assertTrue(rule["shortDescription"]["text"])
            self.assertTrue(rule["fullDescription"]["text"])
            self.assertIn(rule["defaultConfiguration"]["level"],
                          ("error", "warning", "note"))
        self.assertEqual(run_["columnKind"], "unicodeCodePoints")
        results = run_["results"]
        self.assertEqual(len(results), 4)
        levels = set()
        for result in results:
            self.assertEqual(driver["rules"][result["ruleIndex"]]["id"],
                             result["ruleId"])
            self.assertIn(result["level"], ("error", "warning", "note"))
            levels.add(result["level"])
            self.assertTrue(result["message"]["text"])
            (location,) = result["locations"]
            physical = location["physicalLocation"]
            uri = physical["artifactLocation"]["uri"]
            self.assertNotIn("\\", uri)
            self.assertNotIn(" ", uri)
            region = physical["region"]
            self.assertGreaterEqual(region["startLine"], 1)
            self.assertGreaterEqual(region["startColumn"], 1)
            self.assertGreater(region["endColumn"], region["startColumn"])
        self.assertEqual(levels, {"error", "note"})

    def test_sarif_with_no_findings(self):
        write(self.path("a.py"), "x = 1\n")
        code, out, _ = run(self.tmp, "--format", "sarif")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["runs"][0]["results"], [])

    def test_github_annotations(self):
        self.make_tree()
        code, out, _ = run(self.tmp, "--format", "github",
                           "--severity", "info")
        self.assertEqual(code, 1)
        lines = out.splitlines()
        self.assertEqual(len(lines), 4)
        for line in lines:
            self.assertRegex(
                line,
                r"^::(error|warning|notice) file=[^,]+,line=\d+,col=\d+,"
                r"title=GG\d{3} [a-z-]+::.+")
        self.assertEqual(sum(l.startswith("::notice ") for l in lines), 1)
        self.assertEqual(sum(l.startswith("::error ") for l in lines), 3)
        self.assertTrue(out.isascii())

    def test_github_escaping(self):
        write(self.path("a,b.py"), "a\u200bb\n")
        _, out, _ = run(self.path("a,b.py"), "--format", "github")
        self.assertIn("a%2Cb.py,line=1,col=2", out)

    def test_github_keeps_non_ascii_path(self):
        # Regression (0.1.1): "docs/<Hebrew>.md" became "docs/<U+05E9>...".
        from ghostglyph import scan_text
        from ghostglyph.formats import format_github
        hebrew = "".join(map(chr, (0x05E9, 0x05DC, 0x05D5, 0x05DD)))
        rlo, zwsp = chr(0x202E), chr(0x200B)
        findings = scan_text("x" + rlo, filename="docs/" + hebrew + ".md")
        out = format_github(findings)
        self.assertIn("file=docs/" + hebrew + ".md,line=1,col=2,", out)
        self.assertIn("<U+202E RLO>", out)
        self.assertNotIn(rlo, out)
        # Workflow-command escaping still applies to the path.
        findings = scan_text("x" + rlo, filename="a%b:c,d.md")
        self.assertIn("file=a%25b%3Ac%2Cd.md,", format_github(findings))
        # Bidi controls and invisible characters in a path stay visible.
        name = "x" + rlo + "y" + zwsp + "z.md"
        out = format_github(scan_text("x" + rlo, filename=name))
        self.assertIn("file=x<U+202E>y<U+200B>z.md,", out)
        self.assertNotIn(rlo, out)
        self.assertNotIn(zwsp, out)
        # Through the CLI, with a real file.
        write(self.path(hebrew + ".py"), "a" + zwsp + "b\n")
        code, out, _ = run(self.path(hebrew + ".py"), "--format", "github")
        self.assertEqual(code, 1)
        self.assertIn(hebrew + ".py,line=1,col=2,", out)


class OptionTests(CliCase):
    def test_severity_threshold(self):
        write(self.path("a.md"), "Bonjour\u00a0!\n")
        code, out, _ = run(self.tmp)
        self.assertEqual((code, out), (0, ""))
        code, out, _ = run(self.tmp, "--severity", "info")
        self.assertEqual(code, 1)
        self.assertIn("info GG040", out)
        write(self.path("b.py"), "x\u00a0= 1\n")
        code, out, _ = run(self.tmp, "--severity", "error")
        self.assertEqual((code, out), (0, ""))

    def test_select_and_ignore(self):
        self.make_tree()
        _, out, _ = run(self.tmp, "--select", "GG010")
        self.assertEqual(len(out.splitlines()), 1)
        _, out, _ = run(self.tmp, "--select", "GG010,GG030")
        self.assertEqual(len(out.splitlines()), 2)
        _, out, _ = run(self.tmp, "--select", "GG010", "--select", "GG060")
        self.assertEqual(len(out.splitlines()), 2)
        code, out, _ = run(self.tmp, "--ignore", "GG0")
        self.assertEqual((code, out), (0, ""))
        _, out, _ = run(self.tmp, "--ignore", "tag-characters")
        self.assertNotIn("GG010", out)

    def test_unknown_rule_selector(self):
        code, _, err = run(self.tmp, "--select", "XX1")
        self.assertEqual(code, 2)
        self.assertIn("unknown rule selector", err)

    def test_profile_override(self):
        write(self.path("a.md"), "Bonjour\u00a0!\n")
        code, out, _ = run(self.tmp, "--profile", "code")
        self.assertEqual(code, 1)
        self.assertIn("warning GG040", out)
        write(self.path("b.py"), "x\u00a0= 1\n")
        code, out, _ = run(self.path("b.py"), "--profile", "prose")
        self.assertEqual((code, out), (0, ""))

    def test_prompt_profile_by_name(self):
        write(self.path("CLAUDE.md"), "Be nice \u2066now\u2069.\n")
        write(self.path("other.md"), "Be nice \u2066now\u2069.\n")
        code, out, _ = run(self.tmp)
        self.assertEqual(code, 1)
        self.assertIn("CLAUDE.md", out)
        self.assertNotIn("other.md", out)

    def test_inline_suppression(self):
        write(self.path("a.py"),
              "x = 'a\u200bb'  # ghostglyph: ignore[GG030]\n")
        code, out, _ = run(self.tmp)
        self.assertEqual((code, out), (0, ""))
        code, out, _ = run(self.tmp, "--no-inline-ignore")
        self.assertEqual(code, 1)
        self.assertIn("GG030", out)

    def test_explain_and_list_rules(self):
        code, out, _ = run("--list-rules")
        self.assertEqual(code, 0)
        for rule in RULES.values():
            self.assertIn(rule.id, out)
            self.assertIn(rule.name, out)
        for key in ("GG010", "gg010", "tag-characters"):
            code, out, _ = run("--explain", key)
            self.assertEqual(code, 0)
            self.assertIn("GG010 tag-characters", out)
            self.assertIn(RULES["GG010"].details, out)
        code, _, err = run("--explain", "GG999")
        self.assertEqual(code, 2)
        self.assertIn("unknown rule", err)

    def test_every_rule_can_be_explained(self):
        for rule_id in RULES:
            code, out, _ = run("--explain", rule_id)
            self.assertEqual(code, 0)
            self.assertTrue(out.isascii())

    def test_version(self):
        code, out, _ = run("--version")
        self.assertEqual(code, 0)
        self.assertIn(__version__, out)

    def test_bad_option_exits_two(self):
        code, _, _ = run("--format", "xml")
        self.assertEqual(code, 2)


class DiscoveryTests(CliCase):
    BAD = "a\u200bb = 1\n"

    def test_ignore_file(self):
        for name in ("keep.py", "skip.gen.py", "vendor/lib.py",
                     "src/vendor/deep.py", "docs/old/a.py", "docs/new/a.py",
                     "build.py/x.py"):
            write(self.path(*name.split("/")), self.BAD)
        write(self.path(".ghostglyphignore"),
              "# comment\n\n*.gen.py\nvendor/\ndocs/old\nbuild.py/\n")
        code, out, _ = run(self.tmp)
        self.assertEqual(code, 1)
        self.assertEqual(len(out.splitlines()), 2, out)
        self.assertIn("docs/new/a.py:1:2", out)
        self.assertIn("keep.py:1:2", out)

    def test_directory_only_pattern_does_not_match_a_file(self):
        write(self.path("vendor"), self.BAD)
        write(self.path(".ghostglyphignore"), "vendor/\n")
        code, out, _ = run(self.tmp)
        self.assertEqual(code, 1)
        self.assertIn("vendor:1:2", out)

    def test_exclude_option(self):
        write(self.path("a.py"), self.BAD)
        write(self.path("b.py"), self.BAD)
        _, out, _ = run(self.tmp, "--exclude", "b.py")
        self.assertEqual(len(out.splitlines()), 1)
        self.assertIn("a.py", out)

    def test_exclude_option_is_parsed_like_ignore_file(self):
        # Regression (0.1.1): backslashes in --exclude were not converted.
        write(self.path("docs", "legacy", "a.py"), self.BAD)
        write(self.path("keep.py"), self.BAD)
        for pattern in ("docs/legacy", "docs\\legacy", "  docs\\legacy\\  "):
            with self.subTest(pattern=pattern):
                cwd = os.getcwd()
                os.chdir(self.tmp)
                try:
                    _, out, _ = run(".", "--exclude", pattern)
                finally:
                    os.chdir(cwd)
                self.assertEqual(out.splitlines(), ["keep.py:1:2: error "
                                 "GG030 zero-width: Zero-width character "
                                 "inside an identifier-like token: "
                                 "<U+200B ZWSP>"])

    def test_leading_slash_anchors_pattern(self):
        # Regression (0.1.1): the leading "/" of "/build" was discarded.
        from ghostglyph.files import is_ignored
        self.assertFalse(is_ignored("src/build/x.py", False, ["/build"]))
        self.assertTrue(is_ignored("build/x.py", False, ["/build"]))
        self.assertTrue(is_ignored("build", True, ["/build/"]))
        self.assertFalse(is_ignored("build", False, ["/build/"]))
        self.assertTrue(is_ignored("src/build/x.py", False, ["build"]))
        write(self.path("build", "x.py"), self.BAD)
        write(self.path("src", "build", "x.py"), self.BAD)
        write(self.path(".ghostglyphignore"), "/build\n")
        _, out, _ = run(self.tmp)
        self.assertEqual(len(out.splitlines()), 1, out)
        self.assertIn("src/build/x.py:1:2", out)

    def test_skips_git_binary_and_large_files(self):
        write(self.path(".git", "config"), self.BAD)
        write(self.path("__pycache__", "x.py"), self.BAD)
        write(self.path("ok.py"), self.BAD)
        with open(self.path("image.png"), "wb") as handle:
            handle.write(b"\x89PNG\x00\x00\xe2\x80\x8b")
        write(self.path("big.py"), self.BAD * 100)
        code, out, err = run(self.tmp, "--max-size", "500",
                             "--show-skipped")
        self.assertEqual(code, 1)
        self.assertEqual(len(out.splitlines()), 1)
        self.assertIn("ok.py", out)
        self.assertIn("1 file(s) scanned, 2 skipped", err)
        self.assertIn("skipped (binary)", err)
        self.assertIn("skipped (large)", err)
        self.assertNotIn(".git", out + err)

    def test_invalid_utf8_file_is_reported(self):
        with open(self.path("legacy.c"), "wb") as handle:
            handle.write(b"char *s = \"caf\xe9\";\n")
        code, out, _ = run(self.tmp)
        self.assertEqual(code, 1)
        self.assertIn("GG054", out)
        self.assertIn("<invalid byte 0xE9>", out)

    def test_utf16_file(self):
        write(self.path("a.txt"), "a\u200bb\n", encoding="utf-16")
        code, out, _ = run(self.tmp)
        self.assertEqual(code, 1)
        self.assertIn("a.txt:1:2", out)

    def test_bom_at_start_of_file(self):
        write(self.path("a.py"), "x = 1\n", encoding="utf-8-sig")
        code, out, _ = run(self.tmp, "--severity", "info")
        self.assertEqual((code, out), (0, ""))

    def test_crlf_line_numbers(self):
        write(self.path("a.py"), "x = 1\r\ny = 2\r\nz\u200b = 3\r\n")
        _, out, _ = run(self.tmp)
        self.assertIn("a.py:3:2", out)


class StdinTests(CliCase):
    def test_stdin(self):
        code, out, _ = run("--stdin", stdin="a\u200bb\n".encode("utf-8"))
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("<stdin>:1:2: error GG030"))

    def test_stdin_filename_selects_profile(self):
        data = "Bonjour\u00a0!\n".encode("utf-8")
        code, out, _ = run("--stdin", stdin=data)
        self.assertEqual(code, 1)
        code, out, _ = run("--stdin", "--stdin-filename", "a.md", stdin=data)
        self.assertEqual((code, out), (0, ""))

    def test_stdin_with_invalid_bytes(self):
        code, out, _ = run("--stdin", stdin=b"\xff\xfe\xfd ok\n")
        self.assertEqual(code, 1)
        self.assertIn("GG054", out)

    def test_stdin_and_paths_conflict(self):
        code, _, err = run("--stdin", self.tmp, stdin=b"")
        self.assertEqual(code, 2)


class StripOutTests(CliCase):
    DIRTY = ("pay\u200bpal\u00a0= 'ok" + tags("evil") + "'\r\n"
             "s = 'caf\u00e9 \u0645\u06cc\u200c\u062e\u0648'\r\n")
    CLEAN = ("paypal = 'ok'\r\n"
             "s = 'caf\u00e9 \u0645\u06cc\u200c\u062e\u0648'\r\n")

    def test_writes_cleaned_copy_to_new_file(self):
        source = write(self.path("in.py"), self.DIRTY)
        target = self.path("out.py")
        with open(source, "rb") as handle:
            before = handle.read()
        code, out, err = run(source, "--strip-out", target)
        self.assertEqual(code, 1)
        self.assertEqual(len(out.splitlines()), 3)
        self.assertIn("5 character(s) removed, 1 replaced", err)
        with open(source, "rb") as handle:
            self.assertEqual(handle.read(), before)
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), self.CLEAN.encode("utf-8"))
        code, out, _ = run(target, "--severity", "info")
        self.assertEqual((code, out), (0, ""))

    def test_refuses_to_overwrite(self):
        source = write(self.path("in.py"), self.DIRTY)
        target = write(self.path("out.py"), "precious\n")
        code, out, err = run(source, "--strip-out", target)
        self.assertEqual(code, 2)
        self.assertIn("refusing to overwrite", err)
        with open(target, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "precious\n")

    def test_refuses_to_write_onto_the_input(self):
        source = write(self.path("in.py"), self.DIRTY)
        with open(source, "rb") as handle:
            before = handle.read()
        code, _, _ = run(source, "--strip-out", source)
        self.assertEqual(code, 2)
        with open(source, "rb") as handle:
            self.assertEqual(handle.read(), before)

    def test_needs_exactly_one_file(self):
        write(self.path("a.py"), self.DIRTY)
        write(self.path("b.py"), self.DIRTY)
        for argv in ([self.tmp], [self.path("a.py"), self.path("b.py")], []):
            code, _, err = run(*argv, "--strip-out", self.path("out.py"))
            self.assertEqual(code, 2)
            self.assertFalse(os.path.exists(self.path("out.py")))

    def test_from_stdin(self):
        target = self.path("out.txt")
        code, _, _ = run("--stdin", "--strip-out", target,
                         stdin=self.DIRTY.encode("utf-8"))
        self.assertEqual(code, 1)
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), self.CLEAN.encode("utf-8"))

    def test_homoglyphs_are_left_for_manual_review(self):
        source = write(self.path("in.py"), "p\u0430ypal\u200b = 1\n")
        target = self.path("out.py")
        _, _, err = run(source, "--strip-out", target)
        self.assertIn("1 finding(s) left for manual review", err)
        with open(target, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "p\u0430ypal = 1\n")

    def test_invalid_bytes_are_dropped(self):
        with open(self.path("in.c"), "wb") as handle:
            handle.write(b"a\xffb\n")
        target = self.path("out.c")
        run(self.path("in.c"), "--strip-out", target)
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), b"ab\n")

    def test_lone_surrogate_when_gg054_not_reported(self):
        # Regression (0.1.1): UnicodeEncodeError and a stray 0-byte file
        # when the lone surrogate was suppressed or GG054 was ignored.
        data = (b"\xff\xfe" + "s = '".encode("utf-16-le") + b"\x00\xd8"
                + "'  # ghostglyph: ignore\n".encode("utf-16-le"))
        with open(self.path("u16.txt"), "wb") as handle:
            handle.write(data)
        for n, extra in enumerate(([], ["--ignore", "GG054"],
                                   ["--no-inline-ignore"])):
            with self.subTest(extra=extra):
                target = self.path(f"out{n}.txt")
                code, _, err = run(self.path("u16.txt"), "--strip-out",
                                   target, *extra)
                self.assertNotIn("Traceback", err)
                self.assertIn(code, (0, 1))
                with open(target, "rb") as handle:
                    self.assertEqual(handle.read(),
                                     b"s = ''  # ghostglyph: ignore\n")

    def test_failed_encoding_leaves_no_file(self):
        source = write(self.path("in.py"), "x = 1\n")
        target = self.path("out.py")
        with mock.patch("ghostglyph.cli.strip_report",
                        return_value=("a" + chr(0xD800), 0, 0, 0)):
            code, _, err = run(source, "--strip-out", target)
        self.assertEqual(code, 2)
        self.assertIn("nothing written", err)
        self.assertFalse(os.path.lexists(target))
        code, _, _ = run(source, "--strip-out", target)
        self.assertEqual(code, 0)
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(), b"x = 1\n")

    def test_respects_severity_threshold(self):
        source = write(self.path("in.md"), "Bonjour\u00a0!\n")
        target = self.path("out.md")
        code, _, _ = run(source, "--strip-out", target)
        self.assertEqual(code, 0)
        with open(target, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "Bonjour\u00a0!\n")


class ModuleEntryPointTests(unittest.TestCase):
    def test_python_dash_m(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = SRC + os.pathsep + env.get("PYTHONPATH", "")
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [sys.executable, "-m", "ghostglyph", "--stdin", "--format",
             "json"],
            input="x = 'a\u202eb'\n".encode("utf-8"),
            capture_output=True, env=env, timeout=120)
        self.assertEqual(result.returncode, 1, result.stderr)
        document = json.loads(result.stdout.decode("ascii"))
        self.assertEqual(document["findings"][0]["rule"], "GG001")
        self.assertEqual(document["findings"][0]["rendering"],
                         "<U+202E RLO>")


class SarifUriTests(unittest.TestCase):
    def test_absolute_paths_become_file_uris(self):
        from ghostglyph.formats import _sarif_uri
        self.assertEqual(_sarif_uri("C:/Users/a b/x.py"), "file:///C:/Users/a%20b/x.py")
        self.assertEqual(_sarif_uri("C:\\Users\\a b\\x.py"), "file:///C:/Users/a%20b/x.py")
        self.assertEqual(_sarif_uri("/home/u/x y.py"), "file:///home/u/x%20y.py")

    def test_relative_paths_stay_relative_with_forward_slashes(self):
        from ghostglyph.formats import _sarif_uri
        self.assertEqual(_sarif_uri("src/a b.py"), "src/a%20b.py")
        self.assertEqual(_sarif_uri("src\\x.py"), "src/x.py")


class IgnoreFromCurrentDirectoryTests(unittest.TestCase):
    def test_same_decision_for_a_file_and_its_parent_directory(self):
        import tempfile
        from ghostglyph.files import iter_files
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "sub", "deep"))
            for rel in ("sub/a.py", "sub/deep/b.py"):
                with open(os.path.join(tmp, *rel.split("/")), "w") as handle:
                    handle.write("x = 1\n")
            old = os.getcwd()
            os.chdir(tmp)
            try:
                patterns = ["sub/deep"]
                self.assertEqual(list(iter_files(os.path.join("sub", "deep", "b.py"), patterns)), [])
                found = [f.replace(os.sep, "/") for f in iter_files("sub", patterns)]
                self.assertEqual(found, ["sub/a.py"])
            finally:
                os.chdir(old)


if __name__ == "__main__":
    unittest.main()
