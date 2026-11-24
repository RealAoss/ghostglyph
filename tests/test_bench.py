"""The development corpus in bench/ doubles as a regression test."""

import importlib.util
import io
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = os.path.join(ROOT, "bench")


def load(name):
    spec = importlib.util.spec_from_file_location(
        f"ghostglyph_bench_{name}", os.path.join(BENCH, f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BenchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved_path = list(sys.path)
        cls.bench = load("run")
        cls.corpus = load("corpus")

    @classmethod
    def tearDownClass(cls):
        sys.path[:] = cls.saved_path

    def test_every_attack_fires_its_expected_rule(self):
        out = io.StringIO()
        missed, _ = self.bench.evaluate(self.corpus.ATTACKS, [], out)
        self.assertEqual(missed, [], out.getvalue())

    def test_no_false_positives_on_legitimate_samples(self):
        out = io.StringIO()
        _, false_positives = self.bench.evaluate([], self.corpus.LEGIT, out)
        self.assertEqual(false_positives, [], out.getvalue())

    def test_corpus_covers_every_rule_except_info_only_mixing(self):
        from ghostglyph import RULES
        covered = {sample["rule"] for sample in self.corpus.ATTACKS}
        self.assertEqual(set(RULES) - covered, {"GG061"})

    def test_report_mentions_counts(self):
        out = io.StringIO()
        self.bench.evaluate(self.corpus.ATTACKS, self.corpus.LEGIT, out)
        text = out.getvalue()
        self.assertIn(f"Attack samples: {len(self.corpus.ATTACKS)}", text)
        self.assertIn(f"Legitimate samples: {len(self.corpus.LEGIT)}", text)
        self.assertIn("(false positives): 0", text)

    def test_loose_entry_shapes_are_accepted(self):
        attacks = [
            "a\u200bb",
            ("named", "a\u202eb"),
            ("with rule", "p\u0430ypal", "homoglyph-identifier"),
            {"text": "x" + chr(0xE0041), "rules": ["GG010"]},
            {"data": b"\xff", "rule": "GG054"},
        ]
        out = io.StringIO()
        missed, false_positives = self.bench.evaluate(
            attacks, ["plain text", ("n", "more text")], out)
        self.assertEqual((missed, false_positives), ([], []), out.getvalue())

    def test_missing_blind_corpus_is_skipped(self):
        if os.path.exists(os.path.join(BENCH, "blind.py")):
            self.skipTest("bench/blind.py is present")
        out = io.StringIO()
        self.bench.run_blind(out)
        self.assertIn("not present, skipped", out.getvalue())


if __name__ == "__main__":
    unittest.main()
