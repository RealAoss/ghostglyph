"""The scanner: turns text into a list of findings."""

from __future__ import annotations

import codecs
import json
import re
import unicodedata
from dataclasses import dataclass

from . import chars as C
from .confusables import TO_LATIN, all_lookalikes, is_lookalike, skeleton
from .rules import PROFILES, RULES, SEVERITY_ORDER, resolve_selectors

MAX_INVALID_PER_FILE = 10


@dataclass(frozen=True)
class Finding:
    """One reported problem.

    ``line`` and ``column`` are 1-based; the column counts code points.
    ``codepoints`` holds the offending code points. ``rendering`` shows them
    in visible ASCII (``<U+202E RLO>``); neither it nor ``message`` ever
    contains the raw characters. ``offset`` and ``length`` locate the reported
    span in the scanned text, in code points.
    """

    rule: str
    name: str
    severity: str
    line: int
    column: int
    codepoints: tuple[int, ...]
    message: str
    rendering: str
    filename: str | None = None
    offset: int = 0
    length: int = 1

    @property
    def full_message(self) -> str:
        if self.rendering:
            return f"{self.message}: {self.rendering}"
        return self.message

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "name": self.name,
            "severity": self.severity,
            "filename": self.filename,
            "line": self.line,
            "column": self.column,
            "length": self.length,
            "codepoints": [f"U+{cp:04X}" for cp in self.codepoints],
            "message": self.message,
            "rendering": self.rendering,
        }


# --- profiles ---------------------------------------------------------------

_PROSE_EXTENSIONS = frozenset(
    """
    .md .markdown .mdown .mkd .rst .txt .text .adoc .asciidoc .tex .org
    .csv .tsv .po .pot .ftl .strings .arb .xlf .xliff .resx .srt .vtt
    """.split()
)
_PROSE_NAMES = frozenset(
    """
    readme license licence copying changelog changes news authors
    contributors notice todo history
    """.split()
)
_PROMPT_EXTENSIONS = frozenset(
    ".prompt .prompty .mdc .cursorrules .windsurfrules .clinerules".split()
)
_PROMPT_NAMES = frozenset(
    """
    claude.md agents.md gemini.md skill.md copilot-instructions.md
    .cursorrules .windsurfrules .clinerules llms.txt llms-full.txt
    """.split()
)
_PROMPT_DIRS = frozenset({"prompts", "prompt"})
# Inside a prompts directory only text-like files get the prompt profile;
# a script that happens to live there is still code.
_PROMPT_DIR_EXTENSIONS = frozenset(
    "  .md .markdown .txt .text .yaml .yml .json .j2 .jinja .jinja2 .tmpl "
    ".xml".split()
) | {""}


def profile_for(filename: str | None) -> str:
    """Pick a profile from a file name. Unknown names get ``code``."""
    if not filename:
        return "code"
    parts = filename.replace("\\", "/").lower().split("/")
    base = parts[-1]
    stem, dot, ext = base.rpartition(".")
    ext = dot + ext if dot and stem else ""
    if (
        base in _PROMPT_NAMES
        or ext in _PROMPT_EXTENSIONS
        or base.endswith((".prompt.md", ".prompt.txt", ".prompt.yaml",
                          ".prompt.yml", ".instructions.md"))
        or base.startswith(("system_prompt", "system-prompt"))
        or (ext in _PROMPT_DIR_EXTENSIONS
            and any(part in _PROMPT_DIRS for part in parts[:-1]))
    ):
        return "prompt"
    if ext in _PROSE_EXTENSIONS or (not ext and base in _PROSE_NAMES):
        return "prose"
    return "code"


# --- regular expressions ----------------------------------------------------

_LINE_END = re.compile(r"\r\n|\n|\r")
_INTERESTING = re.compile(r"[^\t\x20-\x7e]")
_LETTER_RUN = re.compile(r"[^\W\d_]+")
# ``ignore`` must be a whole word (not ``ignored`` or ``ignore-later``); an
# optional rule list in brackets may follow, with or without a space.
_SUPPRESS = re.compile(r"ghostglyph:\s*ignore(?![\w-])(?:\s*\[([^\]]*)\])?")
# A ``[`` after ``ignore`` that is never closed: a broken rule list, which
# must not silently turn into a bare ``ignore`` of every rule.
_UNCLOSED_LIST = re.compile(r"\s*\[")
_URL = re.compile(
    r"[A-Za-z][A-Za-z0-9+.\-]{1,15}://([^\s/?#\"'<>\\()\[\]{}`|]+)"
)
_BARE_HOST = re.compile(r"(?<![\w.\-])(?:[\w\-]+\.)+[^\W\d_]{2,24}(?![\w\-])")
_PUNYCODE = re.compile(r"(?<![A-Za-z0-9\-])[Xx][Nn]--[A-Za-z0-9\-]+")
_PORT = re.compile(r":\d*$")

_COMMON_TLDS = frozenset(
    """
    com org net edu gov mil int io dev app ai co me info biz xyz online site
    top club shop tech cloud page uk us de fr ru cn jp br in it nl es ca au
    ch se no pl eu tv cc
    """.split()
)


def _is_word_char(ch: str) -> bool:
    return ch == "_" or ch.isalnum()


def _inside_token(line: str, start: int, end: int) -> bool:
    return (
        start > 0
        and end < len(line)
        and _is_word_char(line[start - 1])
        and _is_word_char(line[end])
    )


def _is_wide(ch: str) -> bool:
    return unicodedata.east_asian_width(ch) in ("W", "F")


class _Scan:
    def __init__(self, text: str, profile: str, filename, from_bytes: bool):
        self.text = text
        self.profile = profile
        self.filename = filename
        self.from_bytes = from_bytes
        self.out: list[Finding] = []
        self.suppressed: dict[int, set[str] | None] = {}
        # A byte order mark at the start of the text is not shown by editors,
        # so it must not count as a column: line 1 columns are shifted back
        # by one (offsets still index the text as given).
        self.bom_shift = 1 if text.startswith(chr(C.BOM)) else 0

    # -- helpers -------------------------------------------------------------

    def add(self, rule, severity, lineno, base, col0, length, cps, message,
            rendering=None):
        cps = tuple(cps)
        self.out.append(Finding(
            rule=rule,
            name=RULES[rule].name,
            severity=severity,
            line=lineno,
            column=col0 + 1 - (self.bom_shift if lineno == 1 else 0),
            codepoints=cps,
            message=message,
            rendering=C.render(cps) if rendering is None else rendering,
            filename=self.filename,
            offset=base + col0,
            length=length,
        ))

    def run(self) -> list[Finding]:
        pos = 0
        lineno = 1
        text = self.text
        for match in _LINE_END.finditer(text):
            self.scan_line(lineno, pos, text[pos:match.start()])
            pos = match.end()
            lineno += 1
        self.scan_line(lineno, pos, text[pos:])
        self.cap_invalid()
        return self.out

    def cap_invalid(self):
        invalid = [f for f in self.out if f.rule == "GG054"]
        extra = invalid[MAX_INVALID_PER_FILE:]
        if not extra:
            return
        dropped = set(map(id, extra))
        self.out = [f for f in self.out if id(f) not in dropped]
        first = extra[0]
        self.out.append(Finding(
            rule="GG054", name=RULES["GG054"].name, severity="error",
            line=first.line, column=first.column, codepoints=(),
            message=f"{len(extra)} more invalid sequences in this file are "
                    "not listed",
            rendering="", filename=self.filename, offset=first.offset,
            length=0,
        ))

    # -- one line ------------------------------------------------------------

    def scan_line(self, lineno: int, base: int, line: str):
        if "ghostglyph:" in line:
            match = _SUPPRESS.search(line)
            if match:
                listed = match.group(1)
                if listed is None and _UNCLOSED_LIST.match(line, match.end()):
                    pass  # "ignore [GG051" without "]": suppress nothing
                elif listed is None:
                    self.suppressed[lineno] = None
                else:
                    self.suppressed[lineno] = {
                        part.strip().lower()
                        for part in listed.split(",") if part.strip()
                    }
        if not _INTERESTING.search(line):
            if "xn--" in line.lower():
                self.check_punycode(lineno, base, line)
            return

        n = len(line)
        bidi: list[tuple[int, int]] = []
        i = 0
        while i < n:
            ch = line[i]
            if " " <= ch <= "~" or ch == "\t":
                i += 1
                continue
            cp = ord(ch)
            if cp < 0x20 or 0x7F <= cp <= 0x9F:
                if cp == C.NEL:
                    self.whitespace(lineno, base, line, i, cp)
                else:
                    self.control(lineno, base, i, cp)
                i += 1
            elif cp in C.BIDI_CONTROLS:
                bidi.append((i, cp))
                i += 1
            elif cp in C.BIDI_MARKS:
                severity = "warning" if self.profile == "code" else "info"
                self.add("GG003", severity, lineno, base, i, 1, [cp],
                         "Invisible directional mark")
                i += 1
            elif C.TAG_FIRST <= cp <= C.TAG_LAST:
                i = self.tags(lineno, base, line, i)
            elif C.is_variation_selector(cp):
                i = self.variation_selectors(lineno, base, line, i)
            elif cp == C.BOM and base + i == 0:
                i += 1
            elif cp in C.ZERO_WIDTH_RUN:
                i = self.zero_width(lineno, base, line, i)
            elif cp == C.SOFT_HYPHEN:
                self.soft_hyphen(lineno, base, line, i)
                i += 1
            elif cp in C.INVISIBLE_FILLERS:
                self.filler(lineno, base, line, i, cp)
                i += 1
            elif cp in C.UNUSUAL_WHITESPACE:
                self.whitespace(lineno, base, line, i, cp)
                i += 1
            elif ch.isalnum():
                # Assigned letters and digits; the invisible ones (Hangul
                # fillers) were handled above.
                i += 1
            else:
                category = unicodedata.category(ch)
                if category == "Cs":
                    i = self.invalid(lineno, base, line, i)
                    continue
                if category == "Co":
                    self.add("GG051", "warning", lineno, base, i, 1, [cp],
                             "Private-use code point with no agreed meaning")
                elif category == "Cn":
                    if C.is_noncharacter(cp):
                        self.add("GG052", "warning", lineno, base, i, 1, [cp],
                                 "Unicode noncharacter")
                    else:
                        self.add(
                            "GG053", "warning", lineno, base, i, 1, [cp],
                            "Code point is unassigned in Unicode "
                            f"{C.unicode_version()} (the version known to "
                            "this Python)")
                elif category in ("Zs", "Zl", "Zp"):
                    self.whitespace(lineno, base, line, i, cp)
                i += 1

        if bidi:
            self.bidi(lineno, base, bidi)
        host_spans = self.check_hosts(lineno, base, line)
        if "xn--" in line.lower():
            self.check_punycode(lineno, base, line)
        self.check_words(lineno, base, line, host_spans)

    # -- character rules -----------------------------------------------------

    def control(self, lineno, base, i, cp):
        if cp == 0x0C:
            self.add("GG050", "info", lineno, base, i, 1, [cp],
                     "Form feed control character")
        elif cp in (0x08, 0x1B, 0x7F):
            self.add("GG050", "warning", lineno, base, i, 1, [cp],
                     "Control character that can hide or rewrite text when "
                     "the file is printed to a terminal")
        else:
            self.add("GG050", "warning", lineno, base, i, 1, [cp],
                     "Control character")

    def whitespace(self, lineno, base, line, i, cp):
        code = self.profile == "code"
        if cp in C.LINE_SEPARATORS:
            severity = "error" if code else "warning"
            message = ("Unicode line or paragraph separator: some tools "
                       "treat it as a line break and others do not")
        else:
            severity = "warning" if code else "info"
            message = "Whitespace character that is not an ordinary space"
            if code and cp == C.IDEOGRAPHIC_SPACE:
                before = i > 0 and _is_wide(line[i - 1])
                after = i + 1 < len(line) and _is_wide(line[i + 1])
                if before or after:
                    severity = "info"
        self.add("GG040", severity, lineno, base, i, 1, [cp], message)

    def bidi(self, lineno, base, bidi):
        stack: list[tuple[int, str]] = []
        unbalanced: set[int] = set()
        for index, cp in bidi:
            if cp in C.BIDI_EMBEDDING_OPEN:
                stack.append((index, "E"))
            elif cp in C.BIDI_ISOLATE_OPEN:
                stack.append((index, "I"))
            elif cp == C.PDF:
                if stack and stack[-1][1] == "E":
                    stack.pop()
                else:
                    unbalanced.add(index)
            else:  # PDI
                last = None
                for k in range(len(stack) - 1, -1, -1):
                    if stack[k][1] == "I":
                        last = k
                        break
                if last is None:
                    unbalanced.add(index)
                else:
                    unbalanced.update(j for j, _ in stack[last + 1:])
                    del stack[last:]
        unbalanced.update(j for j, _ in stack)

        for index, cp in bidi:
            label = C.char_label(cp)
            if index in unbalanced:
                if cp in (C.PDF, C.PDI):
                    message = (f"Bidirectional control {label} has no "
                               "matching opener on this line")
                else:
                    message = (f"Bidirectional control {label} is not closed "
                               "before the end of the line, so the rest of "
                               "the line can be displayed out of order")
                self.add("GG001", "error", lineno, base, index, 1, [cp],
                         message)
                continue
            if self.profile == "code":
                severity = "error"
                message = (f"Bidirectional control {label} in source code: "
                           "displayed order can differ from the order the "
                           "compiler reads (Trojan Source)")
            else:
                if self.profile == "prompt" or cp in C.BIDI_OVERRIDES:
                    severity = "warning"
                else:
                    severity = "info"
                message = (f"Bidirectional control {label} changes the "
                           "display order of the surrounding text")
            self.add("GG002", severity, lineno, base, index, 1, [cp], message)

    def tags(self, lineno, base, line, i) -> int:
        n = len(line)
        j = i
        while j < n and C.TAG_FIRST <= ord(line[j]) <= C.TAG_LAST:
            j += 1
        cps = tuple(ord(c) for c in line[i:j])
        if (i > 0 and ord(line[i - 1]) == C.BLACK_FLAG
                and cps in C.EMOJI_FLAG_TAG_SEQUENCES):
            return j
        decoded = "".join(
            chr(cp - 0xE0000) if 0x20 <= cp - 0xE0000 <= 0x7E else "?"
            for cp in cps
        )
        if decoded.strip("?"):
            message = (f"{len(cps)} Unicode tag characters hide the ASCII "
                       f"text {json.dumps(decoded)}")
        else:
            message = (f"{len(cps)} Unicode tag characters outside a valid "
                       "emoji flag sequence")
        self.add("GG010", "error", lineno, base, i, j - i, cps, message)
        return j

    def variation_selectors(self, lineno, base, line, i) -> int:
        n = len(line)
        j = i
        while j < n and C.is_variation_selector(ord(line[j])):
            j += 1
        cps = [ord(c) for c in line[i:j]]
        if j - i >= 2:
            data = bytes(C.variation_selector_byte(cp) for cp in cps)
            if all(0x20 <= b <= 0x7E for b in data):
                shown = "text " + json.dumps(data.decode("ascii"))
            else:
                shown = "bytes " + data[:24].hex()
                if len(data) > 24:
                    shown += "..."
            severity = "error" if j - i >= 4 else "warning"
            self.add(
                "GG020", severity, lineno, base, i, j - i, cps,
                f"Run of {j - i} variation selectors; decoded as one byte "
                f"per selector it carries the {shown}")
            return j
        cp = cps[0]
        prev = line[i - 1] if i > 0 else ""
        if not self.selector_base_ok(cp, prev):
            self.add("GG021", "warning", lineno, base, i, 1, cps,
                     "Variation selector does not follow a character it can "
                     "modify")
        return j

    @staticmethod
    def selector_base_ok(cp: int, prev: str) -> bool:
        if not prev:
            return False
        if cp >= 0xE0100:
            return C.is_cjk_ideograph(ord(prev))
        if prev.isascii():
            return prev.isdigit() or prev in "#*"
        if unicodedata.category(prev)[0] in "CZ":
            return False
        if prev.isalpha() and C.script(prev) in C.SPOOFABLE_SCRIPTS:
            return False
        return True

    def zero_width(self, lineno, base, line, i) -> int:
        n = len(line)
        j = i
        while j < n and ord(line[j]) in C.ZERO_WIDTH_RUN:
            j += 1
        if j - i >= 4:
            cps = [ord(c) for c in line[i:j]]
            kinds = ", ".join(sorted({C.char_label(cp) for cp in cps}))
            self.add("GG031", "error", lineno, base, i, j - i, cps,
                     f"Run of {j - i} zero-width characters ({kinds}), a "
                     "pattern used to encode hidden data")
            return j
        for k in range(i, j):
            self.zero_width_single(lineno, base, line, k)
        return j

    def zero_width_single(self, lineno, base, line, k):
        cp = ord(line[k])
        if cp in C.INVISIBLE_MATH:
            self.add("GG033", "warning", lineno, base, k, 1, [cp],
                     "Invisible mathematical operator")
            return
        prev = line[k - 1] if k > 0 else ""
        nxt = line[k + 1] if k + 1 < len(line) else ""
        if cp == C.ZWJ and (self.emoji_joiner(line, k)
                            or self.script_joiner(prev, nxt)):
            return
        if cp == C.ZWNJ and self.script_joiner(prev, nxt):
            return
        if (cp == C.ZWSP and prev and nxt
                and C.script(prev) in C.ZWSP_SCRIPTS
                and C.script(nxt) in C.ZWSP_SCRIPTS):
            return
        if cp == C.MVS and prev and C.script(prev) == "MONGOLIAN":
            return
        inside = _inside_token(line, k, k + 1)
        severity = "warning"
        if inside and self.profile in ("code", "prompt"):
            severity = "error"
        if cp == C.BOM:
            message = "Byte order mark that is not at the start of the file"
        elif inside:
            message = "Zero-width character inside an identifier-like token"
        else:
            message = "Zero-width character"
        self.add("GG030", severity, lineno, base, k, 1, [cp], message)

    @staticmethod
    def emoji_joiner(line: str, k: int) -> bool:
        if k + 1 >= len(line) or not C.is_emoji_like(line[k + 1]):
            return False
        j = k - 1
        while j >= 0 and C.is_emoji_modifier_or_selector(ord(line[j])):
            j -= 1
        return j >= 0 and C.is_emoji_like(line[j])

    @staticmethod
    def script_joiner(prev: str, nxt: str) -> bool:
        """A joiner is legitimate when it touches a letter or mark of a
        script that uses joiners and does not touch a Latin, Greek or
        Cyrillic letter, an ASCII digit or an underscore."""
        def joins(ch):
            return (bool(ch) and C.script(ch) in C.JOINER_SCRIPTS
                    and unicodedata.category(ch)[0] in "LM")

        def foreign(ch):
            return bool(ch) and (
                (ch.isascii() and _is_word_char(ch))
                or (ch.isalpha() and C.script(ch) in C.SPOOFABLE_SCRIPTS))

        if foreign(prev) or foreign(nxt):
            return False
        return joins(prev) or joins(nxt)

    def soft_hyphen(self, lineno, base, line, i):
        inside = _inside_token(line, i, i + 1)
        if self.profile == "prose":
            severity = "info"
        elif inside:
            severity = "error"
        else:
            severity = "warning"
        message = "Soft hyphen, invisible unless a line breaks at it"
        if inside:
            message += " (inside an identifier-like token)"
        self.add("GG032", severity, lineno, base, i, 1, [C.SOFT_HYPHEN],
                 message)

    def filler(self, lineno, base, line, i, cp):
        prev = line[i - 1] if i > 0 else ""
        nxt = line[i + 1] if i + 1 < len(line) else ""
        if cp in C.HANGUL_JAMO_FILLERS:
            if any(c and C.script(c) == "HANGUL" for c in (prev, nxt)):
                return
        elif cp == C.BRAILLE_BLANK:
            if any(c and 0x2801 <= ord(c) <= 0x28FF for c in (prev, nxt)):
                return
        elif cp == C.CGJ:
            if (prev and not prev.isascii()
                    and unicodedata.category(prev)[0] in "LM"):
                return
        elif cp in C.MONGOLIAN_FVS:
            if prev and C.script(prev) == "MONGOLIAN":
                return
        if cp in C.INVISIBLE_MATH:
            message = "Invisible mathematical operator"
        else:
            message = "Invisible filler or format character"
        self.add("GG033", "warning", lineno, base, i, 1, [cp], message)

    def invalid(self, lineno, base, line, i) -> int:
        n = len(line)
        j = i
        while j < n and 0xD800 <= ord(line[j]) <= 0xDFFF:
            j += 1
        cps = [ord(c) for c in line[i:j]]
        if self.from_bytes and all(0xDC80 <= cp <= 0xDCFF for cp in cps):
            shown = "".join(f"<invalid byte 0x{cp - 0xDC00:02X}>"
                            for cp in cps[:12])
            if len(cps) > 12:
                shown += f"...(+{len(cps) - 12} more)"
            self.add("GG054", "error", lineno, base, i, j - i, cps,
                     "Bytes that are not valid UTF-8", rendering=shown)
        else:
            self.add("GG054", "error", lineno, base, i, j - i, cps,
                     "Lone surrogate code point")
        return j

    # -- hostnames -----------------------------------------------------------

    def check_hosts(self, lineno, base, line) -> list[tuple[int, int]]:
        """Report deceptive non-ASCII host labels; return the flagged spans."""
        candidates: dict[int, str] = {}
        for match in _URL.finditer(line):
            authority = match.group(1)
            start = match.start(1)
            at = authority.rfind("@")
            if at >= 0:
                start += at + 1
                authority = authority[at + 1:]
            authority = _PORT.sub("", authority).rstrip(".,;:!")
            if authority:
                candidates[start] = authority
        for match in _BARE_HOST.finditer(line):
            host = match.group()
            if host.rsplit(".", 1)[-1].lower() in _COMMON_TLDS:
                candidates.setdefault(match.start(), host)

        spans = []
        for start, host in candidates.items():
            if host.isascii():
                continue
            labels = host.split(".")
            has_ascii_label = any(
                label.isascii() and any(c.isalpha() for c in label)
                and not label.lower().startswith("xn--")
                for label in labels
            )
            pos = start
            for label in labels:
                if label and not label.isascii():
                    if self.host_label(lineno, base, pos, label,
                                       has_ascii_label):
                        spans.append((pos, pos + len(label)))
                pos += len(label) + 1
        return spans

    def host_label(self, lineno, base, col0, label, has_ascii_label) -> bool:
        kind, cps = _classify_label(label)
        shown = C.safe_text(label)
        if kind == "mixed":
            self.add(
                "GG070", "error", lineno, base, col0, len(label), cps,
                f"Hostname label \"{shown}\" mixes scripts; with look-alikes "
                f"replaced it reads \"{C.safe_text(skeleton(label))}\"")
            return True
        if kind == "whole" and has_ascii_label:
            self.add(
                "GG070", "warning", lineno, base, col0, len(label), cps,
                f"Hostname label \"{shown}\" consists only of letters that "
                f"look like Latin letters; it reads \"{skeleton(label)}\"")
            return True
        return False

    def check_punycode(self, lineno, base, line):
        for match in _PUNYCODE.finditer(line):
            label = match.group()
            col0 = match.start()
            try:
                decoded = label[4:].encode("ascii").decode("punycode")
                if not decoded or any(
                        unicodedata.category(c)[0] == "C" for c in decoded):
                    raise UnicodeError("empty result or control characters")
            except (UnicodeError, ValueError, OverflowError, IndexError):
                self.add("GG071", "warning", lineno, base, col0, len(label),
                         [], "Label has the punycode prefix but does not "
                         "decode to a usable label", rendering="")
                continue
            shown = C.safe_text(decoded)
            kind, cps = _classify_label(decoded)
            every = [ord(c) for c in decoded if not c.isascii()]
            if kind == "mixed":
                self.add(
                    "GG070", "error", lineno, base, col0, len(label), cps,
                    f"Punycode label decodes to \"{shown}\", which mixes "
                    "scripts; with look-alikes replaced it reads "
                    f"\"{C.safe_text(skeleton(decoded))}\"")
            elif kind == "whole":
                self.add(
                    "GG070", "warning", lineno, base, col0, len(label), cps,
                    f"Punycode label decodes to \"{shown}\", which consists "
                    "only of letters that look like Latin letters; it reads "
                    f"\"{skeleton(decoded)}\"")
            else:
                self.add("GG071", "info", lineno, base, col0, len(label),
                         every, f"Punycode label decodes to \"{shown}\"")

    # -- words ---------------------------------------------------------------

    def check_words(self, lineno, base, line, host_spans):
        for match in _LETTER_RUN.finditer(line):
            word = match.group()
            if word.isascii():
                continue
            start = match.start()
            if any(a <= start and match.end() <= b for a, b in host_spans):
                continue
            self.compatibility(lineno, base, start, word)
            scripts = [C.script(ch) for ch in word]
            present = set(scripts) & C.SPOOFABLE_SCRIPTS
            if len(present) < 2:
                continue
            hit = self.lookalike_group(word, scripts, present)
            if hit is None:
                if self.profile == "code":
                    names = " and ".join(sorted(s.capitalize()
                                                for s in present))
                    cps = [ord(ch) for ch in word if not ch.isascii()]
                    self.add("GG061", "info", lineno, base, start, len(word),
                             cps, f"Word \"{C.safe_text(word)}\" mixes "
                             f"{names} letters")
                continue
            own, members = hit
            cps = [ord(ch) for ch in members]
            shown = C.safe_text(word)
            if own == C.LATIN:
                message = (f"Word \"{shown}\" is Cyrillic but contains "
                           "Latin letters that look like Cyrillic ones")
            else:
                message = (f"Word \"{shown}\" contains {own.capitalize()} "
                           "letters that look like Latin ones; it reads "
                           f"\"{C.safe_text(skeleton(word))}\"")
            if C.GREEK in present and C.CYRILLIC not in present:
                severity = "warning"
            elif self.profile == "prose":
                severity = "warning"
            else:
                severity = "error"
            self.add("GG060", severity, lineno, base, start, len(word), cps,
                     message)

    @staticmethod
    def lookalike_group(word, scripts, present):
        """Find a script whose letters in ``word`` are all look-alikes of
        another script present in the word. Returns (script, letters)."""
        best = None
        for own in sorted(present):
            members = [ch for ch, s in zip(word, scripts) if s == own]
            others = present - {own}
            if own == C.LATIN:
                # Latin letters posing as Cyrillic: only when they are a
                # strict minority of a Cyrillic word.
                if C.CYRILLIC not in others:
                    continue
                others = {C.CYRILLIC}
                if len(members) * 2 >= len(word):
                    continue
            if all(any(is_lookalike(ch, own, other) for other in others)
                   for ch in members):
                if best is None or len(members) < len(best[1]):
                    best = (own, members)
        return best

    def compatibility(self, lineno, base, start, word):
        if len(word) < 2:
            return
        cps = []
        for ch in word:
            if ch.isascii() or unicodedata.category(ch) not in ("Lu", "Ll"):
                continue
            folded = unicodedata.normalize("NFKC", ch)
            if folded != ch and folded.isascii() and folded.isalpha():
                cps.append(ord(ch))
        if not cps:
            return
        severity = "info" if self.profile == "prose" else "warning"
        folded = unicodedata.normalize("NFKC", word)
        self.add(
            "GG062", severity, lineno, base, start, len(word), cps,
            f"Word contains compatibility letters; after NFKC normalization "
            f"it is \"{C.safe_text(folded)}\"")


def _classify_label(label: str):
    """Classify a hostname label: ("mixed" | "whole" | None, code points)."""
    letters = [ch for ch in label if ch.isalpha()]
    present = {C.script(ch) for ch in letters} & C.SPOOFABLE_SCRIPTS
    if len(present) >= 2:
        cps = [ord(ch) for ch in letters
               if not ch.isascii() and C.script(ch) != C.LATIN]
        if not cps:
            cps = [ord(ch) for ch in letters if not ch.isascii()]
        return "mixed", cps
    if present and present <= {C.CYRILLIC, C.GREEK} and all_lookalikes(label):
        return "whole", [ord(ch) for ch in letters]
    return None, []


# --- public API -------------------------------------------------------------


def _resolve_profile(profile, filename) -> str:
    if profile in (None, "auto"):
        return profile_for(filename)
    if profile not in PROFILES:
        raise ValueError(
            f"unknown profile {profile!r}; expected one of "
            f"{', '.join(PROFILES)} or 'auto'")
    return profile


def _scan(text, *, filename, profile, select, ignore, min_severity,
          inline_ignore, from_bytes) -> list[Finding]:
    if not isinstance(text, str):
        raise TypeError("scan_text expects str; use scan_bytes for bytes")
    if min_severity not in SEVERITY_ORDER:
        raise ValueError(f"unknown severity {min_severity!r}")
    profile = _resolve_profile(profile, filename)
    selected = resolve_selectors(select) if select else set(RULES)
    if ignore:
        selected -= resolve_selectors(ignore)
    scan = _Scan(text, profile, filename, from_bytes)
    threshold = SEVERITY_ORDER[min_severity]
    result = []
    for finding in scan.run():
        if finding.rule not in selected:
            continue
        if SEVERITY_ORDER[finding.severity] < threshold:
            continue
        if inline_ignore and finding.line in scan.suppressed:
            listed = scan.suppressed[finding.line]
            if (listed is None or finding.rule.lower() in listed
                    or finding.name in listed):
                continue
        result.append(finding)
    result.sort(key=lambda f: (f.line, f.column, f.rule))
    return result


def scan_text(text: str, *, filename: str | None = None,
              profile: str = "auto", select=None, ignore=None,
              min_severity: str = "warning",
              inline_ignore: bool = True) -> list[Finding]:
    """Scan a string and return the findings, sorted by position.

    ``profile`` is ``"code"``, ``"prose"``, ``"prompt"`` or ``"auto"`` (pick
    by ``filename``; ``code`` when there is no file name). ``select`` and
    ``ignore`` take rule IDs, ID prefixes or rule names. Findings below
    ``min_severity`` are dropped; pass ``"info"`` to get everything.
    ``inline_ignore=False`` disables ``ghostglyph: ignore[...]`` comments.
    """
    return _scan(text, filename=filename, profile=profile, select=select,
                 ignore=ignore, min_severity=min_severity,
                 inline_ignore=inline_ignore, from_bytes=False)


def decode_bytes(data: bytes) -> tuple[str, str]:
    """Decode file content without ever failing.

    UTF-16 and UTF-32 are recognised by their byte order mark. Everything
    else is read as UTF-8; bytes that are not valid UTF-8 become lone
    surrogates (``surrogateescape``) so that the scanner can report them.
    Returns ``(text, encoding)``.
    """
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        try:
            return data.decode("utf-32"), "utf-32"
        except UnicodeDecodeError:
            pass
    elif data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        try:
            return data.decode("utf-16", "surrogatepass"), "utf-16"
        except UnicodeDecodeError:
            pass
    return data.decode("utf-8", "surrogateescape"), "utf-8"


def scan_bytes(data: bytes, *, filename: str | None = None,
               profile: str = "auto", select=None, ignore=None,
               min_severity: str = "warning",
               inline_ignore: bool = True) -> list[Finding]:
    """Scan raw file content. Invalid UTF-8 is reported, never raised."""
    text, encoding = decode_bytes(bytes(data))
    return _scan(text, filename=filename, profile=profile, select=select,
                 ignore=ignore, min_severity=min_severity,
                 inline_ignore=inline_ignore,
                 from_bytes=encoding == "utf-8")


# --- cleaning ---------------------------------------------------------------

_REMOVE_RULES = frozenset({
    "GG001", "GG002", "GG003", "GG010", "GG020", "GG021", "GG030", "GG031",
    "GG032", "GG033", "GG050", "GG052", "GG054",
})
_REPLACE_RULES = frozenset({"GG040"})


def strip_report(text: str, findings) -> tuple[str, int, int, int]:
    """Clean ``text`` according to ``findings``.

    Returns ``(cleaned, removed, replaced, untouched)``: characters removed,
    whitespace characters replaced, and findings that cannot be fixed
    mechanically (homoglyphs, hostnames, private-use and unassigned code
    points) and were left alone.

    Lone surrogates (invalid bytes or unpaired UTF-16 halves) are always
    removed, whether or not they were reported, so that the result can be
    encoded as UTF-8.
    """
    actions: dict[int, str] = {}
    untouched = 0
    for finding in findings:
        if finding.rule in _REMOVE_RULES:
            for offset in range(finding.offset,
                                finding.offset + finding.length):
                actions[offset] = ""
        elif finding.rule in _REPLACE_RULES:
            cp = finding.codepoints[0] if finding.codepoints else 0x20
            newline = cp in C.LINE_SEPARATORS or cp == C.NEL
            actions[finding.offset] = "\n" if newline else " "
        else:
            untouched += 1
    out = []
    removed = replaced = 0
    for offset, ch in enumerate(text):
        action = actions.get(offset)
        if action is None and 0xD800 <= ord(ch) <= 0xDFFF:
            action = ""
        if action is None:
            out.append(ch)
        elif action == "":
            removed += 1
        else:
            out.append(action)
            replaced += 1
    return "".join(out), removed, replaced, untouched


def strip_text(text: str, findings) -> str:
    """Return ``text`` with the characters reported in ``findings`` removed
    (or, for unusual whitespace, replaced by a plain space or newline).

    Only mechanical fixes are made; see :func:`strip_report`.
    """
    return strip_report(text, findings)[0]


__all__ = [
    "Finding", "scan_text", "scan_bytes", "decode_bytes", "strip_text",
    "strip_report", "profile_for", "TO_LATIN",
]
