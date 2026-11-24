"""Robustness: random input must never raise, and reports stay ASCII."""

import random
import unittest

from ghostglyph import profile_for, scan_bytes, scan_text, strip_text

ZWNJ, ZWJ = chr(0x200C), chr(0x200D)
ARABIC_HEH, ARABIC_MEEM = chr(0x0647), chr(0x0645)

# Code points that exercise every branch of the scanner.
POOL = [
    0x00, 0x08, 0x09, 0x0A, 0x0C, 0x0D, 0x1B, 0x20, 0x23, 0x2A, 0x2E, 0x2F,
    0x30, 0x3A, 0x40, 0x41, 0x5F, 0x61, 0x78, 0x6E, 0x2D, 0x7F, 0x85, 0xA0,
    0xAD, 0xE9, 0x034F, 0x0378, 0x0391, 0x03BF, 0x0430, 0x043E, 0x0438,
    0x05D0, 0x061C, 0x0645, 0x06CC, 0x0915, 0x094D, 0x0E01, 0x115F, 0x1160,
    0x1100, 0x180B, 0x180E, 0x1820, 0x2000, 0x200B, 0x200C, 0x200D, 0x200E,
    0x200F, 0x2028, 0x2029, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x202F,
    0x2060, 0x2061, 0x2066, 0x2067, 0x2068, 0x2069, 0x206A, 0x20E3, 0x2640,
    0x2764, 0x2800, 0x2801, 0x3000, 0x3164, 0x4E2D, 0xAC00, 0xD800, 0xDC80,
    0xDFFF, 0xE000, 0xFB01, 0xFDD0, 0xFE00, 0xFE0F, 0xFEFF, 0xFF21, 0xFFA0,
    0xFFF9, 0xFFFE, 0x1D41A, 0x1F3F4, 0x1F3FD, 0x1F468, 0x1F600, 0x1FFFF,
    0xE0000, 0xE0001, 0xE0041, 0xE0067, 0xE007F, 0xE0100, 0xE01EF, 0xF0000,
    0x10FFFF,
]


class FuzzTests(unittest.TestCase):
    def test_random_text_never_raises(self):
        rng = random.Random(20261124)
        for round_ in range(400):
            length = rng.randint(0, 60)
            text = "".join(chr(rng.choice(POOL)) for _ in range(length))
            if round_ % 3 == 0:
                text = "https://" + text + ".com/ " + "xn" + "--" + text
            for profile in ("code", "prose", "prompt"):
                findings = scan_text(text, profile=profile,
                                     min_severity="info")
                for f in findings:
                    self.assertTrue(f.message.isascii(), ascii(text))
                    self.assertTrue(f.rendering.isascii(), ascii(text))
                    self.assertGreaterEqual(f.line, 1)
                    self.assertGreaterEqual(f.column, 1)
                    self.assertLessEqual(f.offset + f.length, len(text))
                cleaned = strip_text(text, findings)
                self.assertLessEqual(len(cleaned), len(text))

    def test_random_bytes_never_raise(self):
        rng = random.Random(7)
        for _ in range(300):
            data = bytes(rng.randrange(256)
                         for _ in range(rng.randint(0, 80)))
            self.assertIsInstance(scan_bytes(data, min_severity="info"),
                                  list)

    def test_random_punycode_never_raises(self):
        rng = random.Random(11)
        alphabet = "abcdefghijklmnopqrstuvwxyz0123456789-"
        for _ in range(500):
            label = "".join(rng.choice(alphabet)
                            for _ in range(rng.randint(1, 20)))
            scan_text("xn" + "--" + label + ".com", min_severity="info")

    def test_stripping_everything_reported_leaves_nothing_to_strip(self):
        rng = random.Random(3)
        removable = ("GG001", "GG002", "GG003", "GG010", "GG020", "GG021",
                     "GG030", "GG031", "GG032", "GG033", "GG040", "GG050",
                     "GG052", "GG054")
        for _ in range(200):
            text = "".join(chr(rng.choice(POOL))
                           for _ in range(rng.randint(0, 40)))
            current = text
            for _ in range(6):
                findings = scan_text(current, select=removable,
                                     min_severity="info")
                if not findings:
                    break
                current = strip_text(current, findings)
            self.assertEqual(
                scan_text(current, select=removable, min_severity="info"),
                [], ascii(text))


class JoinerEdgeTests(unittest.TestCase):
    def test_joiner_at_the_start_or_end_of_an_arabic_word(self):
        for text in (" " + ZWJ + ARABIC_HEH, ARABIC_HEH + ZWJ + " ",
                     ARABIC_MEEM + ZWNJ + ".", ZWNJ + ARABIC_MEEM):
            with self.subTest(text=ascii(text)):
                self.assertEqual(scan_text(text, min_severity="info"), [])

    def test_joiner_touching_latin_is_reported(self):
        for text in ("a" + ZWJ + ARABIC_HEH, ARABIC_HEH + ZWNJ + "a",
                     ARABIC_HEH + ZWJ + "_", "1" + ZWNJ + ARABIC_MEEM,
                     " " + ZWJ + " ", ZWNJ):
            with self.subTest(text=ascii(text)):
                rules = [f.rule for f in scan_text(text)]
                self.assertEqual(rules, ["GG030"])


class PromptDirectoryTests(unittest.TestCase):
    def test_only_text_like_files_in_a_prompts_directory(self):
        self.assertEqual(profile_for("prompts/system.md"), "prompt")
        self.assertEqual(profile_for("prompts/agent.yaml"), "prompt")
        self.assertEqual(profile_for("app/prompt/base"), "prompt")
        self.assertEqual(profile_for("prompts/build.py"), "code")
        self.assertEqual(profile_for("prompts/render.js"), "code")


if __name__ == "__main__":
    unittest.main()
