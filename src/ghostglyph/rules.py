"""Rule registry: every finding ghostglyph can report is described here."""

from __future__ import annotations

from dataclasses import dataclass

SEVERITIES = ("info", "warning", "error")
SEVERITY_ORDER = {name: index for index, name in enumerate(SEVERITIES)}

PROFILES = ("code", "prose", "prompt")


@dataclass(frozen=True)
class Rule:
    """Static description of one rule.

    ``severity`` is the highest severity the rule normally reports. Several
    rules report a lower severity in the ``prose`` profile; ``details`` says so.
    """

    id: str
    name: str
    severity: str
    summary: str
    details: str


_RULES = [
    Rule(
        "GG001", "bidi-unbalanced", "error",
        "Bidirectional embedding, override or isolate control that is not "
        "closed on the same line, or a closing control without an opener.",
        "LRE, RLE, LRO, RLO (closed by PDF) and LRI, RLI, FSI (closed by PDI) "
        "change the display order of the text that follows. When one is left "
        "open at the end of a line, the rest of the line is displayed in an "
        "order that differs from what a compiler or interpreter reads. This "
        "is the core of the Trojan Source attack (CVE-2021-42574). Reported "
        "as an error in every profile.",
    ),
    Rule(
        "GG002", "bidi-control", "error",
        "Bidirectional embedding, override or isolate control that is "
        "balanced on its line.",
        "Even a correctly closed pair can reorder a comment or string so "
        "that code appears to be inside or outside of it. ghostglyph does "
        "not parse programming languages, so in the code profile every such "
        "control is an error wherever it occurs. In the prose profile "
        "overrides (LRO, RLO) are warnings and balanced embeddings and "
        "isolates are info, because they are legitimate in mixed "
        "right-to-left and left-to-right text. In the prompt profile all of "
        "them are warnings.",
    ),
    Rule(
        "GG003", "bidi-mark", "warning",
        "Invisible directional mark (LRM, RLM, ALM).",
        "These marks do not reorder long stretches of text and are common "
        "in right-to-left writing, but they are invisible and rarely belong "
        "in source code. Warning in the code profile, info in prose and "
        "prompt.",
    ),
    Rule(
        "GG010", "tag-characters", "error",
        "Unicode Tag characters (U+E0000 to U+E007F), which can carry "
        "hidden ASCII text.",
        "Each tag character mirrors one ASCII character and is rendered as "
        "nothing by most software. Text encoded this way is invisible to a "
        "human reader but is still read by language models and other "
        "programs (often called ASCII smuggling). The finding shows the "
        "decoded text. The only accepted use is the three emoji subdivision "
        "flags (England, Scotland, Wales): U+1F3F4 followed by the tag "
        "spelling of gbeng, gbsct or gbwls and U+E007F.",
    ),
    Rule(
        "GG020", "variation-selector-run", "error",
        "Two or more consecutive variation selectors.",
        "A variation selector (U+FE00 to U+FE0F, U+E0100 to U+E01EF) "
        "modifies the single character before it. No valid sequence "
        "contains two in a row. Runs are a known way to hide arbitrary "
        "bytes after a visible character: there are 256 selectors, one per "
        "byte value. The finding shows the bytes decoded with that mapping. "
        "Runs of four or more are errors; runs of two or three are warnings "
        "because they also occur as copy and paste damage.",
    ),
    Rule(
        "GG021", "variation-selector-misplaced", "warning",
        "A single variation selector that does not follow a plausible base "
        "character.",
        "Reported when a selector follows nothing, whitespace, a control or "
        "format character, or a Latin, Greek or Cyrillic letter, and when a "
        "supplementary selector (U+E0100 and up) follows anything other "
        "than a CJK ideograph. ghostglyph does not carry the full list of "
        "standardized variation sequences, so this is a plausibility check, "
        "not validation.",
    ),
    Rule(
        "GG030", "zero-width", "warning",
        "Zero-width character (ZWSP, ZWNJ, ZWJ, word joiner, Mongolian "
        "vowel separator, or a byte order mark that is not at the start of "
        "the file).",
        "These characters have no width and can split or alter a word "
        "without changing how it looks. Context matters: ZWJ between emoji, "
        "ZWJ and ZWNJ next to a letter of a script that uses joiners "
        "(Arabic, Syriac, Indic scripts and others) and not touching a "
        "Latin, Greek or Cyrillic letter, ZWSP between Thai, Lao, Khmer "
        "or Myanmar characters, and a byte order mark at offset zero are "
        "not reported. Inside an identifier-like token the severity is "
        "error in the code and prompt profiles; otherwise it is a warning.",
    ),
    Rule(
        "GG031", "zero-width-run", "error",
        "Four or more consecutive zero-width characters.",
        "Long runs of zero-width characters are used to encode hidden data "
        "(for example one bit per character) and to fingerprint text. No "
        "writing system needs such a run, so the context exceptions of "
        "GG030 do not apply.",
    ),
    Rule(
        "GG032", "soft-hyphen", "warning",
        "Soft hyphen (U+00AD).",
        "A soft hyphen is invisible unless a line happens to break at it. "
        "It is legitimate in typeset prose, so it is info in the prose "
        "profile. In code and prompt files it is a warning, and an error "
        "when it sits inside an identifier-like token.",
    ),
    Rule(
        "GG033", "invisible-filler", "warning",
        "Invisible filler or format character (Hangul fillers, invisible "
        "math operators, blank braille pattern, combining grapheme joiner, "
        "deprecated format characters and similar).",
        "These characters render as nothing or as a blank. Exceptions: "
        "Hangul choseong and jungseong fillers next to Hangul jamo, the "
        "blank braille pattern next to other braille patterns, the "
        "combining grapheme joiner after a non-ASCII letter or mark, and "
        "Mongolian free variation selectors after Mongolian letters.",
    ),
    Rule(
        "GG040", "unusual-whitespace", "warning",
        "Whitespace other than space, tab and the usual line endings "
        "(NBSP, en and em spaces, ideographic space, U+2028, U+2029, NEL "
        "and others).",
        "In source code such characters look like a space but are not "
        "treated as one by many tools. Warning in the code profile (error "
        "for U+2028 and U+2029, which some languages treat as line breaks "
        "and others do not; info for an ideographic space next to East "
        "Asian wide characters). In the prose and prompt profiles they are "
        "info, because they are normal typography, except U+2028 and "
        "U+2029 which stay warnings.",
    ),
    Rule(
        "GG050", "control-character", "warning",
        "C0 or C1 control character other than tab, line feed and carriage "
        "return.",
        "Control characters such as escape or backspace can hide or "
        "rewrite text when a file is printed to a terminal. Form feed is "
        "reported as info because some code bases use it as a page "
        "separator.",
    ),
    Rule(
        "GG051", "private-use", "warning",
        "Private-use code point.",
        "Private-use characters have no agreed meaning. They are used by "
        "icon fonts, and have also been used to pass data that reviewers "
        "cannot read.",
    ),
    Rule(
        "GG052", "noncharacter", "warning",
        "Unicode noncharacter (U+FDD0 to U+FDEF and the last two code "
        "points of each plane).",
        "Noncharacters are reserved for internal use and should not appear "
        "in interchanged text.",
    ),
    Rule(
        "GG053", "unassigned", "warning",
        "Code point that is unassigned in the Unicode version of the "
        "running Python.",
        "The result depends on the Unicode database of the interpreter: a "
        "character added in a newer Unicode version is reported as "
        "unassigned by an older Python.",
    ),
    Rule(
        "GG054", "invalid-encoding", "error",
        "Invalid UTF-8 bytes or a lone surrogate code point.",
        "Bytes that are not valid UTF-8 are displayed differently by "
        "different tools. ghostglyph reports them and continues. At most "
        "ten locations are listed per file, followed by a count.",
    ),
    Rule(
        "GG060", "homoglyph-identifier", "error",
        "Word that mixes scripts where the letters of one script are all "
        "look-alikes of the other (for example a Cyrillic letter inside a "
        "Latin identifier).",
        "Words are split at underscores and digits. A word is reported "
        "when it mixes Latin with Cyrillic or Greek and every Cyrillic or "
        "Greek letter in it is in the built-in look-alike table, or when a "
        "mostly Cyrillic word contains a few Latin letters that all have "
        "Cyrillic look-alikes. Cyrillic cases are errors in the code and "
        "prompt profiles and warnings in prose. Greek cases are warnings "
        "everywhere, because scientific code legitimately joins Greek and "
        "Latin letters. Words written entirely in one script are never "
        "reported by this rule. The table is a hand-written subset, not "
        "the Unicode confusables data.",
    ),
    Rule(
        "GG061", "mixed-script-identifier", "info",
        "Word that mixes Latin, Cyrillic or Greek letters without matching "
        "the look-alike table.",
        "Reported only in the code profile, at info severity, so it is "
        "hidden unless --severity info is used.",
    ),
    Rule(
        "GG062", "compatibility-lookalike", "warning",
        "Word containing compatibility letters that normalize to ASCII "
        "letters (fullwidth, mathematical alphanumeric, ligatures, "
        "letterlike symbols).",
        "Several languages, Python among them, normalize identifiers with "
        "NFKC, so such a word can be the same identifier as its plain "
        "ASCII spelling while looking different, or the reverse. Single "
        "letter words are not reported, to leave mathematical notation "
        "alone. Warning in code and prompt, info in prose.",
    ),
    Rule(
        "GG070", "deceptive-hostname", "error",
        "Hostname with a label that mixes scripts, or that consists "
        "entirely of look-alike letters.",
        "Checked for hosts in URLs (scheme://host) and for bare domain "
        "names ending in a common top-level domain, and for decoded "
        "punycode labels. A label mixing Latin with Cyrillic or Greek is "
        "an error. A label made only of Cyrillic or only of Greek letters "
        "that all have Latin look-alikes is a warning, because it can also "
        "be an ordinary word.",
    ),
    Rule(
        "GG071", "punycode-hostname", "info",
        "Punycode label, decoded for display.",
        "Labels starting with the ACE prefix hide the real characters of "
        "an internationalized domain name. The finding shows the decoded "
        "label with non-ASCII characters in U+XXXX notation. Legitimate "
        "internationalized names are common, so this is info; a label that "
        "cannot be decoded is a warning, and a decoded label that is "
        "deceptive is reported under GG070 instead.",
    ),
]

RULES: dict[str, Rule] = {rule.id: rule for rule in _RULES}
_BY_NAME = {rule.name: rule.id for rule in _RULES}


def resolve_selectors(selectors) -> set[str]:
    """Turn user selectors into a set of rule IDs.

    A selector is a rule ID (``GG010``), an ID prefix (``GG0``, ``GG06``),
    a rule name (``tag-characters``) or ``ALL``. Raises ``ValueError`` for a
    selector that matches nothing.
    """
    if isinstance(selectors, str):
        selectors = [selectors]
    result: set[str] = set()
    for raw in selectors:
        for part in str(raw).split(","):
            part = part.strip()
            if not part:
                continue
            if part.upper() == "ALL":
                result.update(RULES)
                continue
            if part.lower() in _BY_NAME:
                result.add(_BY_NAME[part.lower()])
                continue
            matched = [rid for rid in RULES if rid.startswith(part.upper())]
            if not matched:
                raise ValueError(f"unknown rule selector: {part!r}")
            result.update(matched)
    return result


def find_rule(key: str) -> Rule | None:
    """Look up one rule by exact ID or name (case-insensitive)."""
    key = key.strip()
    if key.upper() in RULES:
        return RULES[key.upper()]
    rid = _BY_NAME.get(key.lower())
    return RULES[rid] if rid else None
