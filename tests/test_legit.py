"""False-positive tests: legitimate multilingual text must not be reported.

Samples are written as escapes so that this file stays pure ASCII.
"""

import unittest

from ghostglyph import scan_bytes, scan_text

PROFILES = ("code", "prose", "prompt")


def tags(message):
    return "".join(chr(0xE0000 + ord(c)) for c in message)


# Text that must produce no finding at all, at any severity, in any profile.
SILENT = {
    "arabic": "\u0645\u0631\u062d\u0628\u0627 \u0628\u0627\u0644\u0639\u0627"
              "\u0644\u0645\u060c \u0643\u064a\u0641 \u062d\u0627\u0644"
              "\u0643\u061f",
    "arabic with harakat": "\u0645\u064e\u0631\u0652\u062d\u064e\u0628\u064b"
                           "\u0627",
    "persian with zwnj": "\u0645\u0646 \u0645\u06cc\u200c\u062e\u0648\u0627"
                         "\u0647\u0645 \u06a9\u062a\u0627\u0628\u200c\u0647"
                         "\u0627 \u0631\u0627 \u0628\u062e\u0648\u0627\u0646"
                         "\u0645.",
    "persian zwnj before punctuation": "\u0646\u0645\u06cc\u200c.",
    "hebrew": "\u05e9\u05dc\u05d5\u05dd \u05e2\u05d5\u05dc\u05dd, \u05de"
              "\u05d4 \u05e0\u05e9\u05de\u05e2?",
    "hebrew with niqqud": "\u05e9\u05b8\u05c1\u05dc\u05d5\u05b9\u05dd",
    "hindi": "\u0928\u092e\u0938\u094d\u0924\u0947 \u0926\u0941\u0928\u093f"
             "\u092f\u093e",
    "hindi with zwj": "\u0915\u094d\u200d\u0937",
    "hindi with zwnj": "\u0915\u094d\u200c\u0937",
    "bengali with zwnj": "\u0989\u09a6\u09cd\u200c\u0998\u09be\u099f\u09a8",
    "malayalam with zwj": "\u0d05\u0d35\u0d28\u0d4d\u200d \u0d35\u0d28"
                          "\u0d4d\u0d28\u0d41",
    "sinhala with zwj": "\u0dc1\u0dca\u200d\u0dbb\u0dd3",
    "russian": "\u041f\u0440\u0438\u0432\u0435\u0442, \u043c\u0438\u0440! "
               "\u041a\u0430\u043a \u0434\u0435\u043b\u0430?",
    "russian with english words": "\u0423\u0441\u0442\u0430\u043d\u043e"
                                  "\u0432\u0438\u0442\u0435 Python \u0438 "
                                  "pip, \u0437\u0430\u0442\u0435\u043c "
                                  "IT-\u043e\u0442\u0434\u0435\u043b.",
    "ukrainian": "\u041f\u0440\u0438\u0432\u0456\u0442, \u0441\u0432\u0456"
                 "\u0442\u0435",
    "greek": "\u039a\u03b1\u03bb\u03b7\u03bc\u03ad\u03c1\u03b1 \u03ba\u03cc"
             "\u03c3\u03bc\u03b5",
    "chinese": "\u4f60\u597d\uff0c\u4e16\u754c\u3002\u8fd9\u662f\u6d4b"
               "\u8bd5\u3002",
    "japanese": "\u3053\u3093\u306b\u3061\u306f\u4e16\u754c\u3001\u30c6"
                "\u30b9\u30c8\u3067\u3059\u3002",
    "korean": "\uc548\ub155\ud558\uc138\uc694 \uc138\uacc4",
    "thai with zwsp": "\u0e2a\u0e27\u0e31\u0e2a\u0e14\u0e35\u200b\u0e04"
                      "\u0e23\u0e31\u0e1a",
    "vietnamese": "Xin ch\u00e0o th\u1ebf gi\u1edbi",
    "german": "Gr\u00fc\u00dfe aus M\u00fcnchen",
    "emoji family": "\U0001F468\u200d\U0001F469\u200d\U0001F467\u200d"
                    "\U0001F466",
    "emoji couple with hearts": "\U0001F469\u200d\u2764\ufe0f\u200d"
                                "\U0001F468",
    "emoji profession with skin tone": "\U0001F469\U0001F3FD\u200d"
                                       "\U0001F4BB",
    "emoji gender sign": "\U0001F9D1\u200d\u2695\ufe0f \U0001F3C3\u200d"
                         "\u2640\ufe0f",
    "rainbow flag": "\U0001F3F3\ufe0f\u200d\U0001F308",
    "skin tones": "\U0001F44B\U0001F3FB \U0001F44D\U0001F3FD "
                  "\U0001F44F\U0001F3FF",
    "keycaps": "1\ufe0f\u20e3 #\ufe0f\u20e3 *\ufe0f\u20e3 0\ufe0f\u20e3",
    "flag of england": "\U0001F3F4" + tags("gbeng") + "\U000E007F",
    "flag of scotland": "\U0001F3F4" + tags("gbsct") + "\U000E007F",
    "flag of wales": "\U0001F3F4" + tags("gbwls") + "\U000E007F",
    "regional indicator flags": "\U0001F1EB\U0001F1F7 \U0001F1EF\U0001F1F5",
    "presentation selectors": "\u2764\ufe0f \u00a9\ufe0f \u2139\ufe0f "
                              "\u2603\ufe0e",
    "ideographic variation sequence": "\u845b\U000E0100\u57ce",
    "bom at file start": "\ufeffhello = 1\n",
    "typographic punctuation": "\u201cQuoted\u201d \u2014 it\u2019s fine"
                               "\u2026 5\u00d73 \u2264 20 \u2192 ok",
    "accented latin identifiers": "caf\u00e9 = na\u00efve + \u00e5ngstr"
                                  "\u00f6m",
    "whole-script identifiers": "\u0438\u043c\u044f = \u03b1 + \u53d8"
                                "\u91cf",
    "international hostnames": "https://b\u00fccher.example/ https://"
                               "\u043f\u0440\u0438\u043c\u0435\u0440."
                               "\u0440\u0444/",
}

# Text that is clean at the default threshold in every profile, but may
# produce info-level findings.
QUIET = {
    "greek letters joined to latin": "\u0394x = 1; \u03bcs = 2; \u0394T",
    "units": "5 \u03bcm, 3 \u00b5s, x \u2208 \u211d",
    "japanese ideographic space": "\u5c71\u7530\u3000\u592a\u90ce",
}


class LegitimateTextTests(unittest.TestCase):
    def test_silent_samples_in_every_profile(self):
        for name, text in SILENT.items():
            for profile in PROFILES:
                with self.subTest(sample=name, profile=profile):
                    findings = scan_text(text, profile=profile,
                                         min_severity="info")
                    self.assertEqual(
                        [(f.rule, f.full_message) for f in findings], [])

    def test_silent_samples_as_utf8_bytes(self):
        for name, text in SILENT.items():
            with self.subTest(sample=name):
                self.assertEqual(
                    scan_bytes(text.encode("utf-8"), min_severity="info"),
                    [])

    def test_quiet_samples_at_default_threshold(self):
        for name, text in QUIET.items():
            for profile in PROFILES:
                with self.subTest(sample=name, profile=profile):
                    self.assertEqual(scan_text(text, profile=profile), [])

    def test_silent_samples_inside_code(self):
        for name, text in SILENT.items():
            if "\n" in text:
                continue
            source = f'message = "{text}"  # {text}\n'
            with self.subTest(sample=name):
                self.assertEqual(
                    scan_text(source, filename="app.py",
                              min_severity="info"), [])


class FrenchPunctuationTests(unittest.TestCase):
    TEXT = ("# Bonjour\u00a0!\n\n"
            "\u00ab\u00a0Tr\u00e8s bien\u00a0\u00bb, dit-elle\u202f; "
            "10\u00a0000\u00a0\u20ac.\n")

    def test_markdown_with_nbsp_is_clean_by_default(self):
        self.assertEqual(scan_text(self.TEXT, filename="notes.md"), [])
        self.assertEqual(scan_text(self.TEXT, profile="prose"), [])

    def test_nbsp_is_still_visible_at_info(self):
        findings = scan_text(self.TEXT, filename="notes.md",
                             min_severity="info")
        self.assertEqual({f.rule for f in findings}, {"GG040"})
        self.assertEqual({f.severity for f in findings}, {"info"})
        self.assertEqual(len(findings), 6)

    def test_same_text_in_code_is_reported(self):
        findings = scan_text(self.TEXT, filename="notes.py")
        self.assertEqual({f.severity for f in findings}, {"warning"})


class MixedDirectionProseTests(unittest.TestCase):
    def test_isolates_and_marks_in_prose_are_clean_by_default(self):
        text = ("The word \u2067\u05e9\u05dc\u05d5\u05dd\u2069 means peace. "
                "\u05e9\u05dc\u05d5\u05dd (C++\u200e)")
        self.assertEqual(scan_text(text, filename="doc.md"), [])
        self.assertEqual(scan_text(text, filename="doc.txt"), [])


if __name__ == "__main__":
    unittest.main()
