# Blind false-positive corpus: ordinary, legitimate text only.
# The file is pure ASCII. Non-ASCII text is produced either by backslash
# escapes or by small transliteration tags of the form [[tag:body]] that are
# expanded by _t() below (ru/el/ar/fa/ur/he = keyboard-style transliteration,
# hi/bn/pa/gu/ta/te/kn/ml = ISCII-layout transliteration, x = hex code points,
# flag = regional-indicator flag, sub = subdivision tag flag).
import re as _re

ATTACKS = []
LEGIT = []


def _mk(keys, base):
    return dict((k, chr(base + i)) for i, k in enumerate(keys))


_RU = _mk("abvgdeZzijklmnoprstufhcCSWQyqEUA", 0x430)
_RU.update({"I": "\u0456", "Y": "\u0457", "J": "\u0454", "G": "\u0491", "O": "\u0451"})

_EL = _mk("abgdezhqiklmnxoprcstufjyw", 0x3B1)
_EL.update({"A": "\u03ac", "E": "\u03ad", "H": "\u03ae", "I": "\u03af",
            "O": "\u03cc", "U": "\u03cd", "W": "\u03ce"})

_AR = {
    "'": 0x621, "|": 0x622, ">": 0x623, "&": 0x624, "<": 0x625, "}": 0x626,
    "A": 0x627, "b": 0x628, "p": 0x629, "t": 0x62A, "v": 0x62B, "j": 0x62C,
    "H": 0x62D, "x": 0x62E, "d": 0x62F, "*": 0x630, "r": 0x631, "z": 0x632,
    "s": 0x633, "$": 0x634, "S": 0x635, "D": 0x636, "T": 0x637, "Z": 0x638,
    "E": 0x639, "g": 0x63A, "f": 0x641, "q": 0x642, "k": 0x643, "l": 0x644,
    "m": 0x645, "n": 0x646, "h": 0x647, "w": 0x648, "Y": 0x649, "y": 0x64A,
    "F": 0x64B, "N": 0x64C, "K": 0x64D, "a": 0x64E, "u": 0x64F, "i": 0x650,
    "~": 0x651, "o": 0x652, ",": 0x60C, "?": 0x61F, ";": 0x61B,
}
_AR = dict((k, chr(v)) for k, v in _AR.items())

_FA = dict(_AR)
_FA.update({"k": "\u06a9", "y": "\u06cc", "P": "\u067e", "J": "\u0686",
            "V": "\u0698", "G": "\u06af", "-": "\u200c"})

_UR = dict(_AR)
_UR.update({"k": "\u06a9", "y": "\u06cc", "h": "\u06c1", "P": "\u067e",
            "J": "\u0686", "G": "\u06af", "1": "\u0679", "2": "\u0688",
            "3": "\u0691", "N": "\u06ba", "4": "\u06be", "5": "\u06d2",
            "6": "\u06d4"})

_HE = _mk("AbgdhwzHTyKklMmNnsEFpCcqrSt", 0x5D0)
_HE.update({"0": "\u05b0", "1": "\u05b5", "2": "\u05b8", "3": "\u05c1",
            "4": "\u05c2", "5": "\u05bc", "i": "\u05b4", "e": "\u05b6",
            "a": "\u05b7", "o": "\u05b9", "u": "\u05bb"})

_MAPS = {"ru": _RU, "el": _EL, "ar": _AR, "fa": _FA, "ur": _UR, "he": _HE}

_INDIC_OFF = {
    "k": 0x15, "K": 0x16, "g": 0x17, "G": 0x18, "V": 0x19, "c": 0x1A,
    "C": 0x1B, "j": 0x1C, "J": 0x1D, "Y": 0x1E, "q": 0x1F, "Q": 0x20,
    "x": 0x21, "X": 0x22, "N": 0x23, "t": 0x24, "T": 0x25, "d": 0x26,
    "D": 0x27, "n": 0x28, "W": 0x29, "p": 0x2A, "P": 0x2B, "b": 0x2C,
    "B": 0x2D, "m": 0x2E, "y": 0x2F, "r": 0x30, "F": 0x31, "l": 0x32,
    "L": 0x33, "Z": 0x34, "v": 0x35, "S": 0x36, "z": 0x37, "s": 0x38,
    "h": 0x39, "*": 0x3C, "a": 0x3E, "i": 0x3F, "I": 0x40, "u": 0x41,
    "U": 0x42, "R": 0x43, "f": 0x46, "e": 0x47, "E": 0x48, "w": 0x4A,
    "o": 0x4B, "O": 0x4C, "+": 0x4D, "~": 0x01, "M": 0x02, "H": 0x03,
    "1": 0x05, "2": 0x06, "3": 0x07, "4": 0x08, "5": 0x09, "6": 0x0A,
    "@": 0x0E, "7": 0x0F, "8": 0x10, "$": 0x12, "9": 0x13, "0": 0x14,
    "%": 0x70,
}
_INDIC_BASE = {"hi": 0x900, "bn": 0x980, "pa": 0xA00, "gu": 0xA80,
               "ta": 0xB80, "te": 0xC00, "kn": 0xC80, "ml": 0xD00}

_TAG = _re.compile(r"\[\[([a-z]+):(.*?)\]\]")


def _check(tag, body, out):
    for ch in out:
        if ch.isascii() and ch.isalpha():
            raise ValueError("untransliterated %r in [[%s:%s]]" % (ch, tag, body))
    return out


def _expand(m):
    tag, body = m.group(1), m.group(2)
    if tag == "x":
        return "".join(" " if p == "_" else chr(int(p, 16)) for p in body.split())
    if tag == "flag":
        return "".join(chr(0x1F1E6 + ord(c) - 65) for c in body)
    if tag == "sub":
        return chr(0x1F3F4) + "".join(chr(0xE0000 + ord(c)) for c in body) + chr(0xE007F)
    out = []
    if tag in _INDIC_BASE:
        base = _INDIC_BASE[tag]
        for c in body:
            if c == "|":
                out.append("\u0964")
            elif c == "&":
                out.append("\u200d")
            elif c == "=":
                out.append("\u200c")
            elif c in _INDIC_OFF:
                out.append(chr(base + _INDIC_OFF[c]))
            else:
                out.append(c)
        return _check(tag, body, "".join(out))
    table = _MAPS[tag]
    up = False
    for c in body:
        if c == "^" and tag in ("ru", "el"):
            up = True
            continue
        r = table.get(c, c)
        if up:
            r = r.upper()
            up = False
        out.append(r)
    return _check(tag, body, "".join(out))


def _t(s):
    s = _TAG.sub(_expand, s)
    if "[[" in s and _TAG.search(s):
        raise ValueError("unexpanded tag")
    return s


def _add(name, filename, category, text, bom=False, eol=None):
    text = _t(text)
    if eol:
        text = text.replace("\n", eol)
    if bom:
        text = "\ufeff" + text
    LEGIT.append({"name": name, "filename": filename, "text": text,
                  "category": category})


# ---------------------------------------------------------------- prose_rtl

_add("arabic readme", "README.ar.md", "prose_rtl", """\
# [[ar:mrHbA bkm fy Alm$rwE]]

[[ar:h*A Alm$rwE mktbp bsyTp lmEAljp AlnSwS.]]

## [[ar:Altvbyt]]

[[ar:$gl Al>mr AltAly:]]

    pip install example

## [[ar:AlAstxdAm]]

[[ar:AlSfHp Alr}ysyp, qAEdp AlbyAnAt, Asm Almstxdm.]]

[[ar:$krA lkm]]
""")

_add("arabic with tashkeel", "dars.txt", "prose_rtl", """\
[[ar:AaloEarabiy~apu lugapN jamiylapN.]]
[[ar:kataba Alowaladu Ald~arosa.]]
[[ar:maroHabFA]]
[[ar:ktAb, qlm, mdrsp]]
""")

_add("persian readme with zwnj", "README.fa.md", "prose_rtl", """\
# [[fa:rAhnmA]]

[[fa:Ayn PrwVh yk ktAbxAnh-y sAdh Ast.]]

## [[fa:nSb]]

[[fa:brAy AjrA dstwr zyr rA wArd knyd:]]

    make install

[[fa:xw$ |mdyd]]
""")

_add("persian prose with zwnj", "dastan.txt", "prose_rtl", """\
[[fa:ktAb-hA rA my-xwAnm.]]
[[fa:nmy-dAnm JrA my-$wd.]]
[[fa:brnAmh-nwysy rA dwst dArm.]]
[[fa:PyAm-hA *xyrh $d.]]
[[fa:zbAn fArsy]] - [[fa:thrAn]]
""")

_add("urdu notes", "urdu.txt", "prose_rtl", """\
[[ur:Ardw Ayk xwbSwrt zbAn h56]]
[[ur:yh dstAwyz Ardw myN lk4y G}y h56]]
[[ur:myN Ardw syk4 rhA hwN6]]
[[ur:xw$ |mdyd]]
[[ur:$kryh]]
""")

_add("hebrew readme", "README.he.md", "prose_rtl", """\
# [[he:mdryK lmStmS]]

[[he:brwkyM hbAyM]]

## [[he:htqnh]]

    npm install

## [[he:hgdrwt]]

[[he:zhw qwbC bdyqh.]]

[[he:twdh rbh]]
""")

_add("hebrew with niqqud", "sipur.txt", "prose_rtl", """\
[[he:S23lwoM]]
[[he:yeled q2T2N hwol1K0 laga5N.]]
[[he:haSe53meS3 zworaHat.]]
[[he:Aim25A]], [[he:Aab25A]], [[he:ba5yit]]
[[he:s1per]], [[he:mayiM]], [[he:leHeM]], [[he:d25g]]
""")

# -------------------------------------------------------------- prose_indic

_add("hindi readme", "README.hi.md", "prose_indic", """\
# [[hi:s+vagt hE]]

[[hi:yh 7k prIk+zN P*a3l hE|]]

[[hi:hiMdI Bart kI rajBaza hE|]]

- [[hi:dil+lI]]
- [[hi:muMb4]]

[[hi:Dn+yvad]]
""")

_add("hindi notes", "hindi.txt", "prose_indic", """\
[[hi:nms+te duniya]]
[[hi:kRpya P*a3l shejeM|]]
[[hi:5pyogkr+ta ka nam]]
[[hi:mUl+y]]: 120
[[hi:mat+ra]]: 4
""")

_add("marathi with eyelash ra", "marathi.txt", "prose_indic", """\
[[hi:nms+kar]]
[[hi:mraQI Baza]]
[[hi:dr+&ya 2Ni xoMgr]]
""")

_add("nepali with zwj", "nepali.txt", "prose_indic", """\
[[hi:nms+te]]
[[hi:nepalI Baza]]
[[hi:5sle kam gr+&yo|]]
""")

_add("bengali readme", "README.bn.md", "prose_indic", """\
# [[bn:nms+kar]]

[[bn:7qi 7kqi prIk+za Pa3l|]]

[[bn:2mi baMlay* kTa bli|]]

- [[bn:baMla Baza]]
- [[bn:Xaka]]

[[bn:Dn+ybad]]
""")

_add("bengali with zwj ya-phala", "bangla.txt", "prose_indic", """\
[[bn:r&+yali]]
[[bn:r&+yam]]
[[bn:baMla Baza]]
[[bn:2mi baMlay* kTa bli|]]
""")

_add("tamil prose", "tamil.txt", "prose_indic", """\
[[ta:vNk+km+ 5lkm+]]
[[ta:tmiZ+ mwZi]]
[[ta:3tu $ru cotWE.]]
[[ta:cfW+WE]]
[[ta:nW+Fi]]
""")

_add("telugu prose", "telugu.txt", "prose_indic", """\
[[te:nms+karM]]
[[te:tflugu Baz]]
[[te:3di $k prIk+z.]]
[[te:Dn+yvadalu]]
""")

_add("kannada prose", "kannada.txt", "prose_indic", """\
[[kn:nms+kar]]
[[kn:kn+nx Bazf]]
[[kn:Dn+yvadgLu]]
""")

_add("malayalam prose with legacy chillu", "malayalam.txt", "prose_indic", """\
[[ml:nms+karM]]
[[ml:mlyaLM]]
[[ml:1vn+&]]
[[ml:nn+di]]
""")

_add("gujarati prose", "gujarati.txt", "prose_indic", """\
[[gu:nms+te]]
[[gu:gujratI Baza]]
[[gu:2Bar]]
""")

_add("punjabi prose", "punjabi.txt", "prose_indic", """\
[[pa:nmskar]]
[[pa:p%jabI]]
[[pa:D%nvad]]
""")

_add("sinhala with zwj", "sinhala.txt", "prose_indic", """\
\u0dc1\u0dca\u200d\u0dbb\u0dd3 \u0dbd\u0d82\u0d9a\u0dcf
\u0dc3\u0dd2\u0d82\u0dc4\u0dbd
""")

# ----------------------------------------------------- prose_cyrillic_greek

_add("russian readme", "README.ru.md", "prose_cyrillic_greek", """\
# [[ru:^dokumentaciA proekta]]

[[ru:^Eta biblioteka pomogaet obrabatyvatq tekstovye fajly.]]

## [[ru:^ustanovka]]

[[ru:^zapustite komandu v kornevom kataloge:]]

    pip install example

## [[ru:^licenziA]]

[[ru:^proekt rasprostranAetsA svobodno.]]
""")

_add("russian story", "rasskaz.txt", "prose_cyrillic_greek", """\
[[ru:^utrom my poSli v les. ^svetilo solnce, peli pticy.]]
[[ru:^k veCeru naCalsA doZdq, i my vernulisq domoj.]]
[[ru:^moskva]] \u2014 [[ru:stolica ^rossii.]]
[[ru:sQeSq Ze eWO Etih mAgkih francuzskih bulok]]
""")

_add("ukrainian readme", "README.uk.md", "prose_cyrillic_greek", """\
# [[ru:^laskavo prosimo]]

[[ru:^cA bIblIoteka dopomagaJ obroblAti tekstovI fajli.]]

## [[ru:^vstanovlennA]]

[[ru:^vikonajte komandu:]]

    make build

[[ru:^dAkuU]]
""")

_add("ukrainian prose", "notatky.txt", "prose_cyrillic_greek", """\
[[ru:^privIt, svIte!]]
[[ru:^ce testovij fajl.]]
[[ru:^kiYv]] \u2014 [[ru:stolicA ^ukraYni.]]
[[ru:^ukraYnsqka mova]]
[[ru:^sqogodnI garna pogoda.]]
[[ru:komp'Uter]], [[ru:koristuvaC]]
""")

_add("greek readme", "README.el.md", "prose_cyrillic_greek", """\
# [[el:^tekmhrIwsh]]

[[el:^autH h biblioqHkh epexergAzetai arjeIa keimEnou.]]

## [[el:^egkatAstash]]

[[el:^ektelEste thn parakAtw entolH:]]

    npm install

## [[el:^Adeia]]

[[el:^eujaristW polU]]
""")

_add("greek prose", "keimeno.txt", "prose_cyrillic_greek", """\
[[el:^geia sou, kOsme]]
[[el:^kalhmEra]]
[[el:^o Hlioc lAmpei kai h qAlassa eInai Hremh.]]
[[el:^ta paidiA paIzoun sthn aulH.]]
[[el:^h ^aqHna eInai h prwteUousa thc ^ellAdac.]]
[[el:^autO eInai Ena dokimastikO arjeIo.]]
""")

# ----------------------------------------------------------- prose_cjk_sea

_add("chinese simplified readme", "README.zh.md", "prose_cjk_sea", """\
# [[x:9879 76EE 7B80 4ECB]]

[[x:6B22 8FCE 4F7F 7528 672C 9879 76EE 3002]]

## [[x:5B89 88C5]]

[[x:8FD0 884C 4EE5 4E0B 547D 4EE4 FF1A]]

    pip install example

## [[x:8BB8 53EF 8BC1]]

MIT
""")

_add("chinese prose", "riji.txt", "prose_cjk_sea", """\
[[x:4F60 597D FF0C 4E16 754C 3002]]
[[x:8FD9 662F 4E00 4E2A 6D4B 8BD5 6587 4EF6 3002]]
[[x:4ECA 5929 5929 6C14 5F88 597D FF0C 6211 4EEC 53BB 516C 56ED 3002]]
[[x:5317 4EAC 3001 4E0A 6D77]]
[[x:8C22 8C22]]
""")

_add("japanese readme", "README.ja.md", "prose_cjk_sea", """\
# [[x:6982 8981]]

[[x:3053 308C 306F 30C6 30B9 30C8 3067 3059 3002]]

## [[x:30A4 30F3 30B9 30C8 30FC 30EB]]

    npm install

## [[x:4F7F 3044 65B9]]

[[x:30D5 30A1 30A4 30EB]] / [[x:30C7 30FC 30BF]] / [[x:30E6 30FC 30B6 30FC]]

## [[x:30E9 30A4 30BB 30F3 30B9]]

MIT
""")

_add("japanese prose", "nikki.txt", "prose_cjk_sea", """\
[[x:3053 3093 306B 3061 306F 4E16 754C]]
[[x:6771 4EAC 306F 65E5 672C 306E 9996 90FD 3067 3059 3002]]
[[x:4ECA 65E5 306F 5929 6C17 304C 3044 3044 3067 3059 3002]]
[[x:65E5 672C 8A9E 306E 6587 7AE0]]
[[x:3042 308A 304C 3068 3046 3054 3056 3044 307E 3059 3002]]
""")

_add("korean readme", "README.ko.md", "prose_cjk_sea", """\
# [[x:C18C AC1C]]

[[x:C774 _ D504 B85C C81D D2B8 B294 _ AC04 B2E8 D55C _ B77C C774 BE0C B7EC B9AC C785 B2C8 B2E4]].

## [[x:C124 CE58]]

    pip install example

## [[x:C0AC C6A9 BC95]]

[[x:D658 C601 D569 B2C8 B2E4]]
""")

_add("korean prose", "ilgi.txt", "prose_cjk_sea", """\
[[x:C548 B155 D558 C138 C694]]
[[x:C774 AC83 C740 _ D14C C2A4 D2B8 _ D30C C77C C785 B2C8 B2E4]].
[[x:C624 B298 _ B0A0 C528 AC00 _ C88B C2B5 B2C8 B2E4]].
[[x:C11C C6B8]], [[x:BD80 C0B0]], [[x:B300 D55C BBFC AD6D]]
[[x:AC10 C0AC D569 B2C8 B2E4]]
""")

_add("thai prose", "thai.txt", "prose_cjk_sea", """\
[[x:E2A E27 E31 E2A E14 E35 E04 E23 E31 E1A]]
[[x:E22 E34 E19 E14 E35 E15 E49 E2D E19 E23 E31 E1A]]
[[x:E19 E35 E48 E04 E37 E2D E44 E1F E25 E4C E17 E14 E2A E2D E1A]]
[[x:E20 E32 E29 E32 E44 E17 E22]]
[[x:E1B E23 E30 E40 E17 E28 E44 E17 E22]] - [[x:E01 E23 E38 E07 E40 E17 E1E]]
[[x:E02 E2D E1A E04 E38 E13]]
""")

_add("vietnamese readme", "README.vi.md", "prose_cjk_sea", """\
# Ti\u1ebfng Vi\u1ec7t

\u0110\xe2y l\xe0 m\u1ed9t t\u1ec7p th\u1eed nghi\u1ec7m.

## C\xe0i \u0111\u1eb7t

    pip install example

## H\u01b0\u1edbng d\u1eabn s\u1eed d\u1ee5ng

Xin ch\xe0o th\u1ebf gi\u1edbi.

## Gi\u1ea5y ph\xe9p

MIT
""")

# ------------------------------------------------------------- prose_latin

_add("turkish readme", "README.tr.md", "prose_latin", """\
# T\xfcrk\xe7e

Bu bir deneme dosyas\u0131d\u0131r.

## Kurulum

\xc7al\u0131\u015ft\u0131rmak i\xe7in a\u015fa\u011f\u0131daki komutu girin:

    make run

## Kullan\u0131m

Merhaba d\xfcnya. Te\u015fekk\xfcrler.
""")

_add("german readme", "README.de.md", "prose_latin", """\
# \xdcbersicht

Diese Bibliothek verarbeitet Textdateien f\xfcr gro\xdfe Projekte.

## Installation

Bitte den folgenden Befehl ausf\xfchren:

    pip install beispiel

## \xc4nderungen

- Gr\xf6\xdfe der Puffer angepasst
- h\xe4ufige Fehler behoben

Viele Gr\xfc\xdfe
""")

_add("german prose with quotes", "brief.txt", "prose_latin", """\
Sehr geehrte Damen und Herren,

wir k\xf6nnen die Lieferung nach M\xfcnchen leider erst n\xe4chste Woche zusagen.
Die Adresse lautet: Hauptstra\xdfe 12, 50667 K\xf6ln.
Sie sagte: \u201eDas ist sch\xf6n.\u201c

Mit freundlichen Gr\xfc\xdfen
""")

_add("french markdown nbsp", "GUIDE.fr.md", "prose_latin", """\
# Guide d\u2019installation

Bonjour\xa0! Bienvenue dans ce projet.

Attention\xa0: la configuration doit \xeatre termin\xe9e avant le lancement.

Qu\u2019est-ce que c\u2019est\xa0? C\u2019est un outil \xab\xa0simple\xa0\xbb et rapide\xa0; il fonctionne partout.

## \xc9tapes

1. T\xe9l\xe9charger l\u2019archive
2. Lancer la commande
""")

_add("french markdown narrow nbsp", "notes.fr.md", "prose_latin", """\
## Questions fr\xe9quentes

Comment \xe7a marche\u202f? Tr\xe8s bien\u202f!

Le prix est de 12\u202f500\xa0\u20ac, soit 15\xa0% de moins.

\xab\u202fVoil\xe0\u202f\xbb, dit-elle\u202f; puis elle sortit.
""")

_add("polish readme", "README.pl.md", "prose_latin", """\
# Witaj \u015bwiecie

To jest pr\xf3bny plik w j\u0119zyku polskim.

## Instalacja

Mo\u017cna uruchomi\u0107 nast\u0119puj\u0105ce polecenie:

    make install

## U\u017cycie

Dzi\u0119kuj\u0119!
""")

_add("spanish markdown", "LEEME.md", "prose_latin", """\
# Instalaci\xf3n

\xa1Hola, mundo! \xbfC\xf3mo est\xe1s?

Este proyecto est\xe1 escrito en espa\xf1ol desde el a\xf1o pasado.

- configuraci\xf3n
- ejecuci\xf3n
""")

_add("english typographic prose", "essay.md", "prose_latin", """\
# On \u201csmart\u201d punctuation

It\u2019s common \u2014 very common \u2014 to see curly quotes, en dashes (pages 10\u201312)
and ellipses\u2026 in ordinary prose.

Temperature: 21\xb0C \xb1 0.5. Size: 3 \xd7 4 m. Price: \xa320 or \u20ac23.

\xa9 Example Project. Caf\xe9 na\xefve r\xe9sum\xe9.
""")

# ------------------------------------------------------------------- emoji

_add("emoji zwj families", "families.md", "emoji", """\
# Family emoji

- [[x:1F468 200D 1F469 200D 1F467 200D 1F466]] family of four
- [[x:1F469 200D 1F469 200D 1F466]] two mothers and a son
- [[x:1F468 200D 1F467]] father and daughter
- [[x:1F9D1 200D 1F91D 200D 1F9D1]] people holding hands
- [[x:1F469 200D 2764 FE0F 200D 1F468]] couple with heart
""")

_add("emoji zwj professions", "team.md", "emoji", """\
## Team roles

| Role | Icon |
|------|------|
| Developer | [[x:1F469 200D 1F4BB]] |
| Astronaut | [[x:1F468 200D 1F680]] |
| Scientist | [[x:1F9D1 200D 1F52C]] |
| Doctor | [[x:1F469 200D 2695 FE0F]] |
| Firefighter | [[x:1F9D1 200D 1F692]] |
""")

_add("emoji skin tones", "reactions.txt", "emoji", """\
thumbs up [[x:1F44D 1F3FB]] [[x:1F44D 1F3FC]] [[x:1F44D 1F3FD]] [[x:1F44D 1F3FE]] [[x:1F44D 1F3FF]]
wave [[x:1F44B 1F3FF]]
developer [[x:1F469 1F3FE 200D 1F4BB]]
shrug [[x:1F937 1F3FB 200D 2642 FE0F]]
runner [[x:1F3C3 200D 2640 FE0F]]
""")

_add("emoji keycaps", "steps.md", "emoji", """\
# Steps

[[x:31 FE0F 20E3]] Clone the repository
[[x:32 FE0F 20E3]] Install dependencies
[[x:33 FE0F 20E3]] Run the tests

Press [[x:23 FE0F 20E3]] or [[x:2A FE0F 20E3]] to return, [[x:30 FE0F 20E3]] for the operator.
""")

_add("emoji country flags", "locales.md", "emoji", """\
# Supported locales

- [[flag:FR]] French
- [[flag:JP]] Japanese
- [[flag:DE]] German
- [[flag:BR]] Portuguese (Brazil)
- [[flag:IN]] Hindi
- [[flag:KR]] Korean
- [[flag:EG]] Arabic
""")

_add("emoji subdivision flags", "fixtures.md", "emoji", """\
# Fixtures

- [[sub:gbeng]] England v [[sub:gbsct]] Scotland, Saturday
- [[sub:gbwls]] Wales v [[flag:IE]] Ireland, Sunday
- [[sub:gbsct]] Scotland v [[flag:FR]] France, next week
""")

_add("emoji presentation selectors", "symbols.txt", "emoji", """\
heart, emoji style: [[x:2764 FE0F]]
smile, text style: [[x:263A FE0E]]
check: [[x:2714 FE0F]]
warning: [[x:26A0 FE0F]]
phone, text style: [[x:260E FE0E]]
arrow, text style: [[x:2194 FE0E]]
copyright, emoji style: [[x:A9 FE0F]]
""")

_add("emoji changelog", "CHANGELOG.md", "emoji", """\
# Changelog

## 1.4.0

- [[x:2728]] Add export command
- [[x:1F41B]] Fix crash on empty input
- [[x:1F4DD]] Update the docs
- [[x:1F525]] Remove dead code
- [[x:1F680]] Faster startup
- [[x:2705]] All tests green [[x:1F389]]
""")

_add("emoji misc zwj sequences", "misc_emoji.txt", "emoji", """\
rainbow flag [[x:1F3F3 FE0F 200D 1F308]]
pirate flag [[x:1F3F4 200D 2620 FE0F]]
heart on fire [[x:2764 FE0F 200D 1F525]]
polar bear [[x:1F43B 200D 2744 FE0F]]
service dog [[x:1F415 200D 1F9BA]]
eye in speech bubble [[x:1F441 FE0F 200D 1F5E8 FE0F]]
""")

_add("emoji in python strings", "status.py", "emoji", """\
ICONS = {
    "ok": "[[x:2705]]",
    "fail": "[[x:274C]]",
    "warn": "[[x:26A0 FE0F]]",
    "dev": "[[x:1F469 200D 1F4BB]]",
}


def render(state):
    # falls back to a plain rocket
    return ICONS.get(state, "[[x:1F680]]")
""")

_add("emoji in json", "reactions.json", "emoji", """\
{
  "reactions": [
    {"name": "thumbsup", "char": "[[x:1F44D 1F3FD]]"},
    {"name": "family", "char": "[[x:1F468 200D 1F469 200D 1F467]]"},
    {"name": "heart", "char": "[[x:2764 FE0F]]"},
    {"name": "flag-jp", "char": "[[flag:JP]]"}
  ]
}
""")

# ----------------------------------------------------------------- cjk_ivs

_add("japanese addresses with ivs", "jusho.txt", "cjk_ivs", """\
[[x:6771 4EAC 90FD 845B E0100 98FE 533A]]
[[x:845B E0101 57CE 5E02]]
[[x:8FBB E0100]]
[[x:6E21 908A E0100]]
""")

_add("ivs explanation markdown", "itaiji.md", "cjk_ivs", """\
# [[x:7570 4F53 5B57]]

Variation selectors pick a specific glyph:

- [[x:845B]] / [[x:845B E0100]] / [[x:845B E0101]]
- [[x:8FBB]] / [[x:8FBB E0100]]
- [[x:7947]] / [[x:7947 E0100]]
""")

_add("ivs in csv", "chimei.csv", "cjk_ivs", """\
code,name
13122,[[x:845B E0100 98FE 533A]]
29211,[[x:845B E0101 57CE 5E02]]
26000,[[x:7947 E0100 5712]]
""")

# ------------------------------------------------ code_nonlatin_identifiers

_add("python russian identifiers", "summa.py", "code_nonlatin_identifiers", """\
def [[ru:vyCislitq_summu]]([[ru:spisok]]):
    [[ru:rezulqtat]] = 0
    for [[ru:znaCenie]] in [[ru:spisok]]:
        [[ru:rezulqtat]] += [[ru:znaCenie]]
    return [[ru:rezulqtat]]


[[ru:cena]] = 120
[[ru:koliCestvo]] = 3
print([[ru:vyCislitq_summu]]([[[ru:cena]], [[ru:koliCestvo]]]))
""")

_add("python greek word identifiers", "timologio.py", "code_nonlatin_identifiers", """\
def [[el:sUnolo]]([[el:lIsta]]):
    [[el:apotElesma]] = 0
    for [[el:timH]] in [[el:lIsta]]:
        [[el:apotElesma]] += [[el:timH]]
    return [[el:apotElesma]]


[[el:posOthta]] = 4
print([[el:sUnolo]]([10, 20, [[el:posOthta]]]))
""")

_add("python chinese identifiers", "jisuan.py", "code_nonlatin_identifiers", """\
def [[x:8BA1 7B97 603B 548C]]([[x:5217 8868]]):
    [[x:7ED3 679C]] = 0
    for [[x:6570 91CF]] in [[x:5217 8868]]:
        [[x:7ED3 679C]] += [[x:6570 91CF]]
    return [[x:7ED3 679C]]


[[x:4EF7 683C]] = 30
print([[x:8BA1 7B97 603B 548C]]([[[x:4EF7 683C]], 12]))
""")

_add("python japanese identifiers", "keisan.py", "code_nonlatin_identifiers", """\
[[x:4FA1 683C]] = 500
[[x:6570 91CF]] = 3
[[x:5408 8A08]] = [[x:4FA1 683C]] * [[x:6570 91CF]]


def [[x:8868 793A]]([[x:540D 524D]]):
    print([[x:540D 524D]], [[x:5408 8A08]])
""")

_add("python hindi identifiers", "ganana.py", "code_nonlatin_identifiers", """\
[[hi:mUl+y]] = 250
[[hi:mat+ra]] = 4
[[hi:yog]] = [[hi:mUl+y]] * [[hi:mat+ra]]


def [[hi:dikha9]]([[hi:nam]]):
    print([[hi:nam]], [[hi:yog]])
""")

_add("python arabic identifiers", "hisab.py", "code_nonlatin_identifiers", """\
[[ar:AlsEr]] = 25
[[ar:Alkmyp]] = 3
[[ar:AlmjmwE]] = [[ar:AlsEr]] * [[ar:Alkmyp]]


def [[ar:AEbE]]([[ar:Asm]]):
    print([[ar:Asm]], [[ar:AlmjmwE]])
""")

_add("javascript russian identifiers", "korzina.js", "code_nonlatin_identifiers", """\
function [[ru:summa]]([[ru:spisok]]) {
  let [[ru:rezulqtat]] = 0;
  for (const [[ru:znaCenie]] of [[ru:spisok]]) {
    [[ru:rezulqtat]] += [[ru:znaCenie]];
  }
  return [[ru:rezulqtat]];
}

const [[ru:cena]] = 99;
console.log([[ru:summa]]([[[ru:cena]], 1]));
""")

_add("go russian identifiers", "summa.go", "code_nonlatin_identifiers", """\
package main

import "fmt"

func [[ru:^summa]]([[ru:spisok]] []int) int {
\t[[ru:rezulqtat]] := 0
\tfor _, [[ru:znaCenie]] := range [[ru:spisok]] {
\t\t[[ru:rezulqtat]] += [[ru:znaCenie]]
\t}
\treturn [[ru:rezulqtat]]
}

func main() {
\tfmt.Println([[ru:^summa]]([]int{1, 2, 3}))
}
""")

_add("sql russian quoted identifiers", "tovary.sql", "code_nonlatin_identifiers", """\
CREATE TABLE "[[ru:tovary]]" (
    "[[ru:nomer]]" INTEGER PRIMARY KEY,
    "[[ru:imA]]" TEXT NOT NULL,
    "[[ru:cena]]" NUMERIC(10, 2)
);

SELECT "[[ru:imA]]", "[[ru:cena]]"
FROM "[[ru:tovary]]"
WHERE "[[ru:cena]]" > 100
ORDER BY "[[ru:imA]]";
""")

_add("typescript greek word identifiers", "kalathi.ts", "code_nonlatin_identifiers", """\
interface Item {
  [[el:Onoma]]: string;
  [[el:timH]]: number;
}

export function [[el:sUnolo]]([[el:lIsta]]: Item[]): number {
  return [[el:lIsta]].reduce((acc, x) => acc + x.[[el:timH]], 0);
}
""")

# ------------------------------------------------- code_nonascii_literals

_add("python german comments", "konto.py", "code_nonascii_literals", """\
# Pr\xfcft, ob der Betrag g\xfcltig ist.
def check_amount(amount):
    # Betr\xe4ge unter null sind nicht zul\xe4ssig
    if amount < 0:
        raise ValueError("Ung\xfcltiger Betrag: muss gr\xf6\xdfer als 0 sein")
    return round(amount, 2)  # auf zwei Stellen runden


CURRENCY = "\u20ac"
""")

_add("javascript french strings", "messages.js", "code_nonascii_literals", """\
// Messages affich\xe9s \xe0 l'utilisateur
export const messages = {
  welcome: "Bienvenue \xe0 bord",
  saved: "Fichier enregistr\xe9 avec succ\xe8s",
  error: "Une erreur s'est produite, r\xe9essayez",
  price: (n) => `${n} \u20ac TTC`,
};
""")

_add("go japanese strings", "aisatsu.go", "code_nonascii_literals", """\
package main

import "fmt"

// [[x:3042 3044 3055 3064]] returns a greeting.
func greet(name string) string {
\treturn "[[x:3053 3093 306B 3061 306F]]" + name
}

func main() {
\tfmt.Println(greet("[[x:4E16 754C]]"))
\tfmt.Println("[[x:4FDD 5B58 3057 307E 3057 305F]]")
}
""")

_add("rust russian comments", "parser.rs", "code_nonascii_literals", """\
// [[ru:^razbiraet stroku na slova.]]
pub fn split_words(input: &str) -> Vec<&str> {
    // [[ru:probely v naCale i konce otbrasyvaUtsA]]
    input.trim().split_whitespace().collect()
}

pub const ERROR: &str = "[[ru:oSibka CteniA fajla]]";
""")

_add("c chinese comments", "buffer.c", "code_nonascii_literals", """\
#include <stdio.h>

/* [[x:8BFB 53D6 6587 4EF6]] */
int read_file(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) {
        /* [[x:6253 5F00 5931 8D25]] */
        puts("[[x:9519 8BEF FF1A 6253 5F00 5931 8D25]]");
        return -1;
    }
    fclose(f);
    return 0;
}
""")

_add("java arabic strings", "Greeter.java", "code_nonascii_literals", """\
public class Greeter {
    private static final String HELLO = "[[ar:mrHbA bAlEAlm]]";
    private static final String SAVED = "[[ar:tm AlHfZ bnjAH]]";

    public static void main(String[] args) {
        System.out.println(HELLO);
        System.out.println(SAVED);
    }
}
""")

_add("shell spanish comments", "copia.sh", "code_nonascii_literals", """\
#!/bin/sh
# Copia de seguridad diaria: comprime el directorio y a\xf1ade la fecha.
set -eu

origen="/var/datos"
destino="/var/copias"

# Crear el directorio si a\xfan no existe
mkdir -p "$destino"
tar -czf "$destino/copia-$(date +%F).tar.gz" "$origen"
echo "Copia terminada con \xe9xito"
""")

_add("python persian strings with zwnj", "i18n_fa.py", "code_nonascii_literals", """\
MESSAGES = {
    "hello": "[[fa:slAm dnyA]]",
    "saved": "[[fa:PyAm-hA *xyrh $d]]",
    "files": "[[fa:Prwndh-hA]]",
    "unknown": "[[fa:nmy-dAnm]]",
}

# [[fa:Ayn yk fAyl |zmAy$y Ast.]]
print(MESSAGES["hello"])
""")

_add("sql multilingual inserts", "seed.sql", "code_nonascii_literals", """\
INSERT INTO cities (id, name, lang) VALUES
    (1, '[[ru:^moskva]]', 'ru'),
    (2, '[[x:6771 4EAC]]', 'ja'),
    (3, '[[ar:AlqAhrp]]', 'ar'),
    (4, 'M\xfcnchen', 'de'),
    (5, '[[el:^aqHna]]', 'el'),
    (6, '[[x:C11C C6B8]]', 'ko');

-- Stra\xdfennamen werden separat geladen
SELECT name FROM cities WHERE lang = 'de';
""")

_add("yaml i18n", "locales.yaml", "code_nonascii_literals", """\
greeting:
  en: Hello
  ru: "[[ru:^privet]]"
  el: "[[el:^kalhmEra]]"
  ar: "[[ar:mrHbA]]"
  he: "[[he:SlwM]]"
  ja: "[[x:3053 3093 306B 3061 306F]]"
  zh: "[[x:4F60 597D]]"
  hi: "[[hi:nms+te]]"
  th: "[[x:E2A E27 E31 E2A E14 E35]]"
# Fran\xe7ais et allemand
  fr: Bonjour
  de: "Gr\xfc\xdf Gott"
""")

_add("json i18n", "translations.json", "code_nonascii_literals", """\
{
  "save": {
    "en": "Save",
    "tr": "Kaydet",
    "pl": "Zapisz zmian\u0119",
    "vi": "L\u01b0u",
    "ko": "[[x:C800 C7A5]]",
    "fa": "[[fa:*xyrh]]",
    "ur": "[[ur:$kryh]]",
    "bn": "[[bn:Dn+ybad]]",
    "ta": "[[ta:nW+Fi]]"
  }
}
""")

_add("html arabic rtl page", "index.ar.html", "code_nonascii_literals", """\
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="utf-8">
  <title>[[ar:AlSfHp Alr}ysyp]]</title>
</head>
<body>
  <h1>[[ar:mrHbA bkm fy Alm$rwE]]</h1>
  <p>[[ar:h*A mlf AxtbAr]]</p>
  <label>[[ar:Asm Almstxdm]] <input name="user"></label>
</body>
</html>
""")

_add("csv multilingual", "cities.csv", "code_nonascii_literals", """\
id,city,country
1,[[ru:^kiYv]],UA
2,[[x:4E0A 6D77]],CN
3,[[he:yrwSlyM]],IL
4,K\xf6ln,DE
5,[[hi:dil+lI]],IN
6,\u0141\xf3d\u017a,PL
7,[[x:E01 E23 E38 E07 E40 E17 E1E]],TH
8,H\xe0 N\u1ed9i,VN
""")

_add("dockerfile german comments", "Dockerfile", "code_nonascii_literals", """\
# Basisabbild f\xfcr den Dienst
FROM python:3.12-slim

LABEL description="Beispieldienst f\xfcr Textpr\xfcfung"

WORKDIR /app
# Abh\xe4ngigkeiten zuerst kopieren, damit der Cache greift
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
CMD ["python", "main.py"]
""")

# -------------------------------------------------------------- greek_math

_add("python statistics greek names", "stats.py", "greek_math", """\
import math

\u03b1 = 0.05
\u03bc = 10.0
\u03c3 = 2.5
n = 40


def z_score(x):
    return (x - \u03bc) / (\u03c3 / math.sqrt(n))


\u03b2 = 1 - 0.8
print(z_score(11.2), \u03b1, \u03b2)
""")

_add("python physics greek names", "wave.py", "greek_math", """\
from math import pi as \u03c0, sin

\u03bb = 0.5      # wavelength in metres
\u03c9 = 2 * \u03c0 * 4  # angular frequency
\u03c6 = \u03c0 / 6    # phase
\u03b5 = 1e-9


def displacement(x, t):
    k = 2 * \u03c0 / \u03bb
    return sin(k * x - \u03c9 * t + \u03c6)
""")

_add("python numeric greek names", "integrate.py", "greek_math", """\
def step(y, f, \u0394, \u03b8=0.5):
    # theta-method step of size \u0394
    return y + \u0394 * ((1 - \u03b8) * f(y) + \u03b8 * f(y + \u0394 * f(y)))


def total(values):
    \u03a3 = 0.0
    for v in values:
        \u03a3 += v
    return \u03a3
""")

_add("markdown formulas with greek", "model.md", "greek_math", """\
# Model notes

The learning rate \u03b1 is fixed at 0.01 and the decay \u03b2 at 0.9.

- \u03bc is the sample mean
- \u03c3 is the standard deviation
- \u03bb controls regularisation
- \u0394 is the step between two measurements

We reject the hypothesis when p < \u03b1.
""")

_add("markdown table with greek", "constants.md", "greek_math", """\
| Symbol | Meaning | Value |
|--------|---------|-------|
| \u03c0 | circle constant | 3.14159 |
| \u03b5 | tolerance | 1e-6 |
| \u03c4 | time constant | 0.2 s |
| \u03a9 | resistance unit | ohm |
| \u03b3 | damping | 0.7 |
""")

_add("lab notes with units", "labnotes.txt", "greek_math", """\
Sample 3: 25 \xb5m film, 4.7 k\u03a9 load, T = 293 K.
Angle \u03b8 measured at 30\xb0, 45\xb0 and 60\xb0.
Result: \u03bb = 532 nm \xb1 2 nm; error \u2264 0.5 %.
x\xb2 + y\xb2 \u2248 r\xb2, with r \u2192 1.
""")

# ------------------------------------------------------------ bom_eol_tabs

_add("bom python", "bom_script.py", "bom_eol_tabs", """\
import sys


def main():
    print("hello from a file saved with a byte order mark")
    return 0


if __name__ == "__main__":
    sys.exit(main())
""", bom=True)

_add("bom csv excel export", "export.csv", "bom_eol_tabs", """\
Name,Stadt,Betrag
Alpha,M\xfcnchen,"1.200,50"
Beta,K\xf6ln,"980,00"
Gamma,D\xfcsseldorf,"45,10"
""", bom=True, eol="\r\n")

_add("bom markdown", "NOTES.md", "bom_eol_tabs", """\
# Notes

This document was saved by an editor that writes a BOM.

- first item
- second item
""", bom=True)

_add("bom russian text crlf", "chitai.txt", "bom_eol_tabs", """\
[[ru:^privet, mir!]]
[[ru:^Eto testovyj fajl.]]
[[ru:^dokumentaciA]]
""", bom=True, eol="\r\n")

_add("crlf text", "readme_win.txt", "bom_eol_tabs", """\
Installation
============

1. Unpack the archive.
2. Run setup.exe.
3. Restart the computer.
""", eol="\r\n")

_add("crlf csv", "orders.csv", "bom_eol_tabs", """\
order_id,item,qty,price
1001,widget,2,9.99
1002,gadget,1,24.50
1003,sprocket,10,0.75
""", eol="\r\n")

_add("old mac cr text", "classic.txt", "bom_eol_tabs", """\
This note was written on an old Macintosh.
Each line ends with a carriage return only.
Nothing else is unusual here.
""", eol="\r")

_add("makefile-style tabs in shell", "build.sh", "bom_eol_tabs", """\
#!/bin/sh
for f in src/*.c; do
\tif [ -f "$f" ]; then
\t\techo "compiling $f"
\t\tcc -c "$f"
\tfi
done
""")

_add("tab separated values", "scores.txt", "bom_eol_tabs", """\
name\tround1\tround2\ttotal
alpha\t10\t12\t22
beta\t8\t15\t23
gamma\t11\t9\t20
""")

_add("nfd file listing", "listing.txt", "bom_eol_tabs", """\
Files copied from the laptop:
re\u0301sume\u0301.pdf
cafe\u0301-menu.txt
Mu\u0308nchen-fotos.zip
""")

# --------------------------------------------------- mixed_language_docs

_add("english with arabic words", "glossary_ar.md", "mixed_language_docs", """\
# Arabic glossary

The word [[ar:ktAb]] means book, and [[ar:qlm]] means pen.

A school is called [[ar:mdrsp]] and a library is [[ar:mktbp]].

To greet someone, say [[ar:mrHbA]] .
""")

_add("english with russian words", "glossary_ru.md", "mixed_language_docs", """\
# Russian glossary

- error: [[ru:oSibka]]
- result: [[ru:rezulqtat]]
- settings: [[ru:nastrojki]]

The menu item labelled [[ru:^ustanovka]] starts the installer.
The command prints [[ru:^privet, mir!]] and exits.
""")

_add("english with japanese words", "glossary_ja.md", "mixed_language_docs", """\
# Japanese glossary

| English | Japanese |
|---------|----------|
| file | [[x:30D5 30A1 30A4 30EB]] |
| data | [[x:30C7 30FC 30BF]] |
| user | [[x:30E6 30FC 30B6 30FC]] |
| settings | [[x:8A2D 5B9A]] |

The capital, [[x:6771 4EAC]] , is written with two kanji.
""")

_add("english with chinese and greek rst", "terms.rst", "mixed_language_docs", """\
Terminology
===========

The Chinese term for configuration is [[x:914D 7F6E]] and for log is [[x:65E5 5FD7]] .

In Greek, a file is [[el:arjeIo]] and a user name is [[el:Onoma jrHsth]] .

Both translations are reviewed before each release.
""")

_add("english with hindi and persian", "translators.md", "mixed_language_docs", """\
# Translator notes

Hindi: keep [[hi:nms+te]] as the greeting and [[hi:Dn+yvad]] for thanks.

Persian: the plural [[fa:ktAb-hA]] must keep its zero-width non-joiner,
and so must [[fa:my-xwAhm]] .
""")

# --------------------------------------------------------------- urls_idn

_add("idn links markdown", "links.md", "urls_idn", """\
# Useful links

- Russian example: <https://[[ru:primer.rf]]/[[ru:stranica]]>
- Greek example: <https://[[el:parAdeigma.dokimH]]/>
- Chinese example: <https://[[x:4F8B 5B50]].[[x:6D4B 8BD5]]/>
- Arabic example: <http://[[ar:mvAl.AxtbAr]]/>
- German example: <https://m\xfcnchen.example/stra\xdfe>
""")

_add("idn url list", "urls.txt", "urls_idn", """\
https://[[ru:primer.ispytanie]]/
https://[[x:4F8B 3048]].[[x:30C6 30B9 30C8]]/
https://[[x:D55C AD6D]].[[x:D14C C2A4 D2B8]]/
https://[[hi:5dahrN.prIk+za]]/
https://xn--e1afmkfd.xn--p1ai/
""")

_add("ordinary urls", "bookmarks.txt", "urls_idn", """\
https://example.com/
https://example.org/docs/getting-started?lang=en&page=2#install
http://localhost:8080/api/v1/items/42
https://sub.domain.example.net/path/to/file.tar.gz
https://example.com/search?q=caf%C3%A9+menu
ftp://ftp.example.org/pub/README
mailto:info@example.com
""")

_add("html links", "links.html", "urls_idn", """\
<ul>
  <li><a href="https://example.com/">Example</a></li>
  <li><a href="https://[[ru:primer.rf]]/">[[ru:^primer]]</a></li>
  <li><a href="https://[[el:parAdeigma.dokimH]]/">[[el:^parAdeigma]]</a></li>
  <li><a href="https://example.org/a?b=1&amp;c=2">Query</a></li>
</ul>
""")

# -------------------------------------------------------- data_config_ascii

_add("plain json package", "package.json", "data_config_ascii", """\
{
  "name": "example-app",
  "version": "1.2.3",
  "scripts": {
    "build": "tsc -p .",
    "test": "node --test"
  },
  "dependencies": {}
}
""")

_add("plain yaml ci", "ci.yaml", "data_config_ascii", """\
name: ci
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: make test
""")

_add("plain sql schema", "schema.sql", "data_config_ascii", """\
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_users_email ON users (email);

SELECT id, email FROM users WHERE created_at > '2024-01-01' LIMIT 10;
""")

_add("plain dockerfile", "Dockerfile", "data_config_ascii", """\
FROM node:20-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginx:1.27-alpine
COPY --from=build /src/dist /usr/share/nginx/html
EXPOSE 80
""")

_add("plain shell script", "deploy.sh", "data_config_ascii", """\
#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:-staging}"
if [[ "$TARGET" != "staging" && "$TARGET" != "production" ]]; then
    echo "usage: $0 [staging|production]" >&2
    exit 2
fi

echo "Deploying to $TARGET..."
rsync -az --delete ./dist/ "deploy@$TARGET.example.com:/srv/app/"
""")

_add("plain html page", "index.html", "data_config_ascii", """\
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Example</title>
  <link rel="stylesheet" href="style.css">
</head>
<body>
  <h1>Hello</h1>
  <p>Fish &amp; chips &mdash; &copy; Example.</p>
</body>
</html>
""")

