"""The repository must pass its own checks.

Every invisible or deceptive character in this repository is written as an
escape or in U+XXXX notation, so the files themselves are plain ASCII and
ghostglyph reports nothing when run on its own source tree.
"""

import os
import unittest

from ghostglyph import scan_path
from ghostglyph.files import is_binary, iter_files

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def repository_files():
    for path in iter_files(ROOT):
        with open(path, "rb") as handle:
            data = handle.read()
        if not is_binary(data):
            yield path, data


class RepositoryTests(unittest.TestCase):
    def test_layout(self):
        for name in ("README.md", "LICENSE", "pyproject.toml",
                     ".pre-commit-hooks.yaml", "src", "tests", "bench"):
            self.assertTrue(os.path.exists(os.path.join(ROOT, name)), name)

    def test_ghostglyph_reports_nothing_on_itself(self):
        # The blind corpus is kept exactly as its author wrote it; one of its
        # legitimate samples is a punycode URL, which is reported at info level.
        findings = [f for f in scan_path(ROOT, min_severity="info")
                    if not (f.rule == "GG071" and f.filename.replace("\\", "/").endswith("bench/blind.py"))]
        self.assertEqual(
            [(f.filename, f.line, f.rule, f.full_message) for f in findings],
            [])

    def test_only_documented_examples_are_suppressed(self):
        # With inline suppression switched off, the only findings are the
        # punycode examples in the README, which are ASCII by nature.
        findings = scan_path(ROOT, min_severity="info", inline_ignore=False)
        for finding in findings:
            with self.subTest(finding=finding.full_message):
                self.assertTrue(finding.filename.replace("\\", "/").endswith(("README.md", "bench/blind.py")))
                self.assertIn(finding.rule, ("GG070", "GG071"))
        self.assertLessEqual(len(findings), 6)

    def test_readme_rules_table_matches_the_registry(self):
        from ghostglyph import RULES
        with open(os.path.join(ROOT, "README.md"), encoding="ascii") as f:
            readme = f.read()
        rows = {}
        for line in readme.splitlines():
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if len(cells) == 4 and cells[0].startswith("GG"):
                rows[cells[0]] = (cells[1], cells[2])
        self.assertEqual(sorted(rows), sorted(RULES))
        for rule_id, rule in RULES.items():
            with self.subTest(rule=rule_id):
                self.assertEqual(rows[rule_id], (rule.name, rule.severity))

    def test_documentation_has_no_emoji_or_personal_paths(self):
        for name in ("README.md", "CONTRIBUTING.md", "CHANGELOG.md"):
            with open(os.path.join(ROOT, name), encoding="ascii") as f:
                text = f.read()
            with self.subTest(name=name):
                self.assertNotIn("Users", text)
                self.assertNotIn("pypi.org", text.lower())

    def test_text_files_are_pure_ascii(self):
        checked = 0
        for path, data in repository_files():
            checked += 1
            with self.subTest(path=os.path.relpath(path, ROOT)):
                self.assertTrue(data.isascii())
                for byte in set(data):
                    self.assertTrue(byte in (9, 10, 13) or 32 <= byte < 127,
                                    f"control byte 0x{byte:02X}")
        self.assertGreater(checked, 15)


if __name__ == "__main__":
    unittest.main()
