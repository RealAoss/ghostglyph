"""Run ghostglyph over the development corpus and print the results.

    python bench/run.py

Prints, per rule, how many attack samples that expect the rule were caught,
and how many legitimate samples produced a finding at the default severity
threshold (false positives).

The development corpus (``corpus.py``) was written together with the rules,
so its numbers are a regression check, not an independent measurement. If a
file ``bench/blind.py`` exists it is evaluated as well and reported
separately; if it is absent it is skipped. ``blind.py`` is expected to be
written by someone who has not read the scanner. Accepted layout:

    ATTACKS = [...]   # also accepted: attacks, ATTACK_SAMPLES, MALICIOUS
    LEGIT = [...]     # also accepted: legit, BENIGN, CLEAN, LEGITIMATE

where each entry is one of

    "text"
    ("name", "text")
    ("name", "text", "GG010")            # expected rule ID or name, optional
    {"name": ..., "text": ... or "data": bytes, "filename": ...,
     "rule": ... or "rules": [...]}      # every key except text/data optional

An attack entry without an expected rule counts as caught when any finding
is reported at the default threshold.

Exit status: 0 when every development attack is caught and there are no
development false positives, otherwise 1. ``blind.py`` never changes the exit
status.
"""

from __future__ import annotations

import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

from ghostglyph import RULES, scan_bytes, scan_text  # noqa: E402
from ghostglyph.rules import find_rule  # noqa: E402

_ATTACK_NAMES = ("ATTACKS", "attacks", "ATTACK_SAMPLES", "MALICIOUS")
_LEGIT_NAMES = ("LEGIT", "legit", "BENIGN", "CLEAN", "LEGITIMATE")


def normalise(entry, index):
    """Turn a corpus entry of any accepted shape into a dict."""
    sample = {"name": f"sample {index + 1}", "filename": None,
              "text": None, "data": None, "rules": []}
    if isinstance(entry, (str, bytes)):
        entry = {"text": entry}
    elif isinstance(entry, (tuple, list)):
        keys = ("name", "text", "rule", "filename")
        entry = dict(zip(keys, entry))
    if not isinstance(entry, dict):
        raise TypeError(f"unsupported corpus entry: {type(entry).__name__}")
    sample["name"] = str(entry.get("name", sample["name"]))
    sample["filename"] = entry.get("filename")
    payload = entry.get("data", entry.get("text"))
    if isinstance(payload, (bytes, bytearray)):
        sample["data"] = bytes(payload)
    elif isinstance(payload, str):
        sample["text"] = payload
    else:
        raise TypeError(f"{sample['name']}: no text or data")
    expected = entry.get("rules", entry.get("rule", entry.get("expected")))
    if isinstance(expected, str):
        expected = [expected]
    for key in expected or []:
        rule = find_rule(str(key))
        sample["rules"].append(rule.id if rule else str(key))
    return sample


def scan(sample, min_severity):
    if sample["data"] is not None:
        return scan_bytes(sample["data"], filename=sample["filename"],
                          min_severity=min_severity)
    return scan_text(sample["text"], filename=sample["filename"],
                     min_severity=min_severity)


def evaluate(attacks, legit, out=sys.stdout):
    """Print a report; return (missed attacks, false positive samples)."""
    attacks = [normalise(e, i) for i, e in enumerate(attacks)]
    legit = [normalise(e, i) for i, e in enumerate(legit)]

    per_rule: dict[str, list[int]] = {}
    missed = []
    caught_default = 0
    for sample in attacks:
        everything = {f.rule for f in scan(sample, "info")}
        default = {f.rule for f in scan(sample, "warning")}
        if default:
            caught_default += 1
        expected = sample["rules"]
        if expected:
            ok = all(rule in everything for rule in expected)
            for rule in expected:
                stats = per_rule.setdefault(rule, [0, 0])
                stats[1] += 1
                stats[0] += rule in everything
        else:
            ok = bool(default)
            stats = per_rule.setdefault("(any)", [0, 0])
            stats[1] += 1
            stats[0] += ok
        if not ok:
            missed.append((sample["name"], expected, sorted(everything)))

    print("Detection per rule (expected rule fired / samples):", file=out)
    for rule in sorted(per_rule):
        hit, total = per_rule[rule]
        name = RULES[rule].name if rule in RULES else ""
        print(f"  {rule:<6} {name:<30} {hit}/{total}", file=out)
    print(f"Attack samples: {len(attacks)}; expected rule fired for "
          f"{len(attacks) - len(missed)}; any finding at the default "
          f"threshold for {caught_default}", file=out)
    for name, expected, got in missed:
        print(f"  MISSED {name}: expected {expected or 'any'}, got {got}",
              file=out)

    false_positives = []
    for sample in legit:
        findings = scan(sample, "warning")
        if findings:
            false_positives.append((sample["name"], findings))
    print(f"Legitimate samples: {len(legit)}; with findings at the default "
          f"threshold (false positives): {len(false_positives)}", file=out)
    for name, findings in false_positives:
        for f in findings:
            print(f"  FALSE POSITIVE {name}: {f.rule} {f.severity} "
                  f"{f.full_message}", file=out)
    return missed, false_positives


def load_blind(path):
    spec = importlib.util.spec_from_file_location("ghostglyph_blind", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    def pick(names):
        for name in names:
            value = getattr(module, name, None)
            if isinstance(value, (list, tuple)):
                return list(value)
        return None

    return pick(_ATTACK_NAMES), pick(_LEGIT_NAMES)


def run_blind(out=sys.stdout):
    path = os.path.join(HERE, "blind.py")
    print("", file=out)
    if not os.path.isfile(path):
        print("Blind corpus: bench/blind.py not present, skipped.", file=out)
        return
    try:
        attacks, legit = load_blind(path)
        if attacks is None and legit is None:
            print("Blind corpus: bench/blind.py defines no ATTACKS or LEGIT "
                  "list, skipped.", file=out)
            return
        print("Blind corpus (bench/blind.py):", file=out)
        evaluate(attacks or [], legit or [], out)
    except Exception as exc:  # the file is outside our control
        print(f"Blind corpus: could not evaluate bench/blind.py "
              f"({type(exc).__name__}: {exc}), skipped.", file=out)


def main(out=sys.stdout) -> int:
    import corpus

    print("Development corpus (bench/corpus.py):", file=out)
    missed, false_positives = evaluate(corpus.ATTACKS, corpus.LEGIT, out)
    run_blind(out)
    return 1 if missed or false_positives else 0


if __name__ == "__main__":
    sys.exit(main())
