"""Character tables and safe rendering helpers.

Every table in this module is written as integer code points, so the source
file itself contains nothing invisible.
"""

from __future__ import annotations

import unicodedata
from functools import lru_cache

# --- bidirectional controls -------------------------------------------------

LRE, RLE, PDF, LRO, RLO = 0x202A, 0x202B, 0x202C, 0x202D, 0x202E
LRI, RLI, FSI, PDI = 0x2066, 0x2067, 0x2068, 0x2069

BIDI_EMBEDDING_OPEN = frozenset({LRE, RLE, LRO, RLO})
BIDI_OVERRIDES = frozenset({LRO, RLO})
BIDI_ISOLATE_OPEN = frozenset({LRI, RLI, FSI})
BIDI_CONTROLS = BIDI_EMBEDDING_OPEN | BIDI_ISOLATE_OPEN | {PDF, PDI}
BIDI_MARKS = frozenset({0x200E, 0x200F, 0x061C})

# --- tag characters ---------------------------------------------------------

TAG_FIRST, TAG_LAST = 0xE0000, 0xE007F
CANCEL_TAG = 0xE007F
BLACK_FLAG = 0x1F3F4


def _tag_sequence(letters: str) -> tuple[int, ...]:
    return tuple(0xE0000 + ord(c) for c in letters) + (CANCEL_TAG,)


# The three subdivision flags that are recommended for general interchange.
EMOJI_FLAG_TAG_SEQUENCES = frozenset(
    _tag_sequence(code) for code in ("gbeng", "gbsct", "gbwls")
)

# --- variation selectors ----------------------------------------------------


def is_variation_selector(cp: int) -> bool:
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF


def variation_selector_byte(cp: int) -> int:
    """Byte value carried by a selector in the common smuggling scheme."""
    if cp <= 0xFE0F:
        return cp - 0xFE00
    return cp - 0xE0100 + 16


# --- zero-width and invisible characters ------------------------------------

ZWSP, ZWNJ, ZWJ, WJ, BOM, MVS = 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x180E
SOFT_HYPHEN = 0x00AD
CGJ = 0x034F

INVISIBLE_MATH = frozenset({0x2061, 0x2062, 0x2063, 0x2064})

# Characters that count towards a zero-width run (GG031).
ZERO_WIDTH_RUN = frozenset({ZWSP, ZWNJ, ZWJ, WJ, BOM, MVS}) | INVISIBLE_MATH

HANGUL_JAMO_FILLERS = frozenset({0x115F, 0x1160})
MONGOLIAN_FVS = frozenset({0x180B, 0x180C, 0x180D, 0x180F})
BRAILLE_BLANK = 0x2800

INVISIBLE_FILLERS = (
    frozenset({0x3164, 0xFFA0, BRAILLE_BLANK, CGJ, 0x17B4, 0x17B5})
    | HANGUL_JAMO_FILLERS
    | MONGOLIAN_FVS
    | INVISIBLE_MATH
    | frozenset(range(0x206A, 0x2070))      # deprecated format characters
    | frozenset(range(0xFFF9, 0xFFFC))      # interlinear annotation controls
    | frozenset(range(0x1D173, 0x1D17B))    # musical format controls
)

# --- whitespace -------------------------------------------------------------

NEL, LINE_SEP, PARA_SEP = 0x0085, 0x2028, 0x2029
IDEOGRAPHIC_SPACE = 0x3000
LINE_SEPARATORS = frozenset({LINE_SEP, PARA_SEP})

UNUSUAL_WHITESPACE = (
    frozenset({0x00A0, 0x1680, 0x202F, 0x205F, IDEOGRAPHIC_SPACE, NEL})
    | frozenset(range(0x2000, 0x200B))
    | LINE_SEPARATORS
)

# --- scripts ----------------------------------------------------------------

LATIN, CYRILLIC, GREEK = "LATIN", "CYRILLIC", "GREEK"
SPOOFABLE_SCRIPTS = frozenset({LATIN, CYRILLIC, GREEK})

# Scripts in which ZWJ and ZWNJ are part of ordinary spelling or shaping.
JOINER_SCRIPTS = frozenset(
    """
    ARABIC SYRIAC NKO MANDAIC MONGOLIAN ADLAM HANIFI PHAGS-PA MANICHAEAN
    SOGDIAN PSALTER DEVANAGARI BENGALI GURMUKHI GUJARATI ORIYA TAMIL TELUGU
    KANNADA MALAYALAM SINHALA TIBETAN MYANMAR KHMER BALINESE JAVANESE
    SUNDANESE BRAHMI KAITHI CHAKMA SHARADA GRANTHA TIRHUTA NEWA MODI TAKRI
    SIDDHAM KHOJKI KHUDAWADI MAHAJANI SAURASHTRA SYLOTI LIMBU LEPCHA MEETEI
    TAI BATAK BUGINESE CHAM REJANG TAGALOG
    """.split()
)

# Scripts written without spaces where ZWSP marks word boundaries.
ZWSP_SCRIPTS = frozenset({"THAI", "LAO", "KHMER", "MYANMAR"})


@lru_cache(maxsize=16384)
def script(ch: str) -> str:
    """Approximate script of a character: the first word of its Unicode name.

    ``unicodedata`` has no Script property, so this is a heuristic. It is
    reliable for the scripts ghostglyph reasons about (Latin, Greek, Cyrillic,
    Arabic, the Indic scripts and so on). Returns ``""`` for unnamed code
    points and for ASCII non-letters.
    """
    if ch.isascii():
        return LATIN if ch.isalpha() else ""
    name = unicodedata.name(ch, "")
    if not name:
        return ""
    return name.split(" ", 1)[0]


def is_cjk_ideograph(cp: int) -> bool:
    return (
        0x3400 <= cp <= 0x4DBF
        or 0x4E00 <= cp <= 0x9FFF
        or 0xF900 <= cp <= 0xFAFF
        or 0x20000 <= cp <= 0x3FFFF
    )


def is_emoji_like(ch: str) -> bool:
    """Rough test for characters that take part in emoji ZWJ sequences.

    ``unicodedata`` does not expose Extended_Pictographic, so this uses the
    main emoji blocks plus symbol categories in the older symbol blocks.
    """
    cp = ord(ch)
    if 0x1F000 <= cp <= 0x1FAFF:
        return True
    if 0x2190 <= cp <= 0x2BFF:
        return unicodedata.category(ch) in ("So", "Sm")
    return cp in (0x00A9, 0x00AE, 0x3030, 0x303D, 0x3297, 0x3299)


def is_emoji_modifier_or_selector(cp: int) -> bool:
    """Characters that may sit between an emoji and a following ZWJ."""
    return (
        cp in (0xFE0E, 0xFE0F, 0x20E3)
        or 0x1F3FB <= cp <= 0x1F3FF
        or 0xE0020 <= cp <= 0xE007F
    )


def is_noncharacter(cp: int) -> bool:
    return 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE


# --- rendering --------------------------------------------------------------

ALIASES = {
    0x0000: "NUL", 0x0008: "BS", 0x000B: "VT", 0x000C: "FF", 0x001B: "ESC",
    0x007F: "DEL", 0x0085: "NEL", 0x00A0: "NBSP", 0x00AD: "SHY",
    0x034F: "CGJ", 0x061C: "ALM", 0x180E: "MVS",
    0x200B: "ZWSP", 0x200C: "ZWNJ", 0x200D: "ZWJ", 0x200E: "LRM",
    0x200F: "RLM", 0x2028: "LS", 0x2029: "PS",
    0x202A: "LRE", 0x202B: "RLE", 0x202C: "PDF", 0x202D: "LRO",
    0x202E: "RLO", 0x202F: "NNBSP", 0x2060: "WJ",
    0x2066: "LRI", 0x2067: "RLI", 0x2068: "FSI", 0x2069: "PDI",
    0xFEFF: "BOM",
}


def char_label(cp: int) -> str:
    """Short ASCII label for a code point: an alias, its name, or its class."""
    alias = ALIASES.get(cp)
    if alias:
        return alias
    if 0xD800 <= cp <= 0xDFFF:
        return "SURROGATE"
    ch = chr(cp)
    name = unicodedata.name(ch, "")
    if name:
        return name
    category = unicodedata.category(ch)
    if category == "Cc":
        return "CONTROL"
    if category == "Co":
        return "PRIVATE USE"
    if is_noncharacter(cp):
        return "NONCHARACTER"
    if category == "Cn":
        return "UNASSIGNED"
    return category


def render_cp(cp: int) -> str:
    """Visible ASCII rendering of one code point, e.g. ``<U+202E RLO>``."""
    return f"<U+{cp:04X} {char_label(cp)}>"


def render(codepoints, limit: int = 8) -> str:
    """Visible ASCII rendering of a sequence of code points."""
    cps = list(codepoints)
    shown = "".join(render_cp(cp) for cp in cps[:limit])
    if len(cps) > limit:
        shown += f"...(+{len(cps) - limit} more)"
    return shown


def safe_text(text: str) -> str:
    """Return ``text`` with everything except printable ASCII as ``<U+XXXX>``."""
    out = []
    for ch in text:
        if " " <= ch <= "~":
            out.append(ch)
        else:
            out.append(f"<U+{ord(ch):04X}>")
    return "".join(out)


def unicode_version() -> str:
    return unicodedata.unidata_version
