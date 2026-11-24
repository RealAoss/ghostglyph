"""A small, hand-written table of Cyrillic and Greek letters that look like
Latin letters in common fonts.

This is NOT the Unicode confusables data (UTS #39). It covers the letters
that are most often used in homoglyph spoofing and deliberately leaves out
weak resemblances, so that ordinary mixed notation is not reported. Keys are
written as escapes; the comment after each line names the letter.
"""

from __future__ import annotations

from .chars import CYRILLIC, GREEK, LATIN, script

CYRILLIC_TO_LATIN = {
    "\u0430": "a",  # CYRILLIC SMALL LETTER A
    "\u0435": "e",  # CYRILLIC SMALL LETTER IE
    "\u043e": "o",  # CYRILLIC SMALL LETTER O
    "\u0440": "p",  # CYRILLIC SMALL LETTER ER
    "\u0441": "c",  # CYRILLIC SMALL LETTER ES
    "\u0443": "y",  # CYRILLIC SMALL LETTER U
    "\u0445": "x",  # CYRILLIC SMALL LETTER HA
    "\u0455": "s",  # CYRILLIC SMALL LETTER DZE
    "\u0456": "i",  # CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I
    "\u0458": "j",  # CYRILLIC SMALL LETTER JE
    "\u0475": "v",  # CYRILLIC SMALL LETTER IZHITSA
    "\u04bb": "h",  # CYRILLIC SMALL LETTER SHHA
    "\u04cf": "l",  # CYRILLIC SMALL LETTER PALOCHKA
    "\u0501": "d",  # CYRILLIC SMALL LETTER KOMI DE
    "\u051b": "q",  # CYRILLIC SMALL LETTER QA
    "\u051d": "w",  # CYRILLIC SMALL LETTER WE
    "\u0410": "A",  # CYRILLIC CAPITAL LETTER A
    "\u0412": "B",  # CYRILLIC CAPITAL LETTER VE
    "\u0415": "E",  # CYRILLIC CAPITAL LETTER IE
    "\u041a": "K",  # CYRILLIC CAPITAL LETTER KA
    "\u041c": "M",  # CYRILLIC CAPITAL LETTER EM
    "\u041d": "H",  # CYRILLIC CAPITAL LETTER EN
    "\u041e": "O",  # CYRILLIC CAPITAL LETTER O
    "\u0420": "P",  # CYRILLIC CAPITAL LETTER ER
    "\u0421": "C",  # CYRILLIC CAPITAL LETTER ES
    "\u0422": "T",  # CYRILLIC CAPITAL LETTER TE
    "\u0423": "Y",  # CYRILLIC CAPITAL LETTER U
    "\u0425": "X",  # CYRILLIC CAPITAL LETTER HA
    "\u0405": "S",  # CYRILLIC CAPITAL LETTER DZE
    "\u0406": "I",  # CYRILLIC CAPITAL LETTER BYELORUSSIAN-UKRAINIAN I
    "\u0408": "J",  # CYRILLIC CAPITAL LETTER JE
    "\u0474": "V",  # CYRILLIC CAPITAL LETTER IZHITSA
    "\u04ae": "Y",  # CYRILLIC CAPITAL LETTER STRAIGHT U
    "\u04c0": "I",  # CYRILLIC LETTER PALOCHKA
    "\u051a": "Q",  # CYRILLIC CAPITAL LETTER QA
    "\u051c": "W",  # CYRILLIC CAPITAL LETTER WE
}

GREEK_TO_LATIN = {
    "\u03b1": "a",  # GREEK SMALL LETTER ALPHA
    "\u03b9": "i",  # GREEK SMALL LETTER IOTA
    "\u03bd": "v",  # GREEK SMALL LETTER NU
    "\u03bf": "o",  # GREEK SMALL LETTER OMICRON
    "\u03c1": "p",  # GREEK SMALL LETTER RHO
    "\u03c5": "u",  # GREEK SMALL LETTER UPSILON
    "\u03c7": "x",  # GREEK SMALL LETTER CHI
    "\u03f2": "c",  # GREEK LUNATE SIGMA SYMBOL
    "\u03f3": "j",  # GREEK LETTER YOT
    "\u0391": "A",  # GREEK CAPITAL LETTER ALPHA
    "\u0392": "B",  # GREEK CAPITAL LETTER BETA
    "\u0395": "E",  # GREEK CAPITAL LETTER EPSILON
    "\u0396": "Z",  # GREEK CAPITAL LETTER ZETA
    "\u0397": "H",  # GREEK CAPITAL LETTER ETA
    "\u0399": "I",  # GREEK CAPITAL LETTER IOTA
    "\u039a": "K",  # GREEK CAPITAL LETTER KAPPA
    "\u039c": "M",  # GREEK CAPITAL LETTER MU
    "\u039d": "N",  # GREEK CAPITAL LETTER NU
    "\u039f": "O",  # GREEK CAPITAL LETTER OMICRON
    "\u03a1": "P",  # GREEK CAPITAL LETTER RHO
    "\u03a4": "T",  # GREEK CAPITAL LETTER TAU
    "\u03a5": "Y",  # GREEK CAPITAL LETTER UPSILON
    "\u03a7": "X",  # GREEK CAPITAL LETTER CHI
    "\u03f9": "C",  # GREEK CAPITAL LUNATE SIGMA SYMBOL
    "\u037f": "J",  # GREEK CAPITAL LETTER YOT
}

TO_LATIN = {**CYRILLIC_TO_LATIN, **GREEK_TO_LATIN}

# Latin letters that have a look-alike in each script.
LATIN_TWINS = {
    CYRILLIC: frozenset(CYRILLIC_TO_LATIN.values()),
    GREEK: frozenset(GREEK_TO_LATIN.values()),
}


def is_lookalike(ch: str, own: str, other: str) -> bool:
    """True if ``ch`` (of script ``own``) has a look-alike in script ``other``."""
    if own == LATIN:
        return ch in LATIN_TWINS.get(other, ())
    twin = TO_LATIN.get(ch)
    if twin is None:
        return False
    if other == LATIN:
        return True
    return twin in LATIN_TWINS.get(other, ())


def skeleton(text: str) -> str:
    """Replace every table entry in ``text`` by its Latin look-alike."""
    return "".join(TO_LATIN.get(ch, ch) for ch in text)


def all_lookalikes(text: str) -> bool:
    """True if ``text`` has letters and every one is a Cyrillic or Greek
    letter from the table."""
    letters = [ch for ch in text if ch.isalpha()]
    return bool(letters) and all(ch in TO_LATIN for ch in letters)


__all__ = [
    "CYRILLIC_TO_LATIN", "GREEK_TO_LATIN", "TO_LATIN", "LATIN_TWINS",
    "is_lookalike", "skeleton", "all_lookalikes", "script",
]
