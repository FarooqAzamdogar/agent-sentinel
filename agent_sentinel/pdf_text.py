"""The text a PDF draws, and which of it a reader does not see: for a PDF that a skill carries.

Of a PDF the scan searched the bytes for scripts and actions (carried_files.py) and read no text. So an order
to the agent that is written in a PDF passed, and one written there in white or invisible text passed without
the person who opened the file ever seeing it. `read(data)` pulls the text out of the file's bytes, best effort,
with Python's own library, and hands it back in two parts for the caller's own rules:

  * `shown`: text drawn where a reader sees it, in the order of the content streams (the order a page is
    drawn in, which is not always the order it is read in);
  * `unseen`: text drawn in a way a reader does not see: in rendering mode 3 (invisible) or 7 (clip only); in
    a font whose size, as `Tf` sets it, is under 1 unit, or before any `Tf` set one; in white (every part of
    the colour within 2 % of white), or with an opacity of 2 % or less set by `gs`, for the paint its mode
    uses: the fill in modes 0 and 4, the stroke in modes 1 and 5, both in modes 2 and 6.

What is read:

  * the objects found by looking for "N G obj" through the whole file, the later of two with one number, and
    the objects kept in object streams (/Type /ObjStm). The cross-reference table is not used, since a file
    can write anything there;
  * streams packed with FlateDecode, LZWDecode (both with the PNG and TIFF predictors), ASCIIHexDecode,
    ASCII85Decode and RunLengthDecode, and with a chain of these. /Length may be a reference or wrong: the
    stream then ends at "endstream";
  * the pages of the page tree, each with its own /Resources or those of its /Pages parents, and the forms a
    page draws with `Do`, each with its own, to a depth of MAX_FORM_DEPTH. A file with no page tree that can
    be followed is read stream by stream: every stream that holds text operators, with the fonts of the whole
    file by their names;
  * the operators BT, ET, Tf, Tj, TJ, ' and ", Td, TD, Tm, T*, Tc, Tw, Tz, TL, Tr, q, Q, cm, gs and Do, and the
    colour operators g, rg, k, G, RG, K, cs, CS, sc, scn, SC and SCN in the device colour spaces and in the
    ICC-based and calibrated ones of the same shape;
  * a font's codes by its /ToUnicode map (bfchar and bfrange, with the code length of its codespacerange, two
    bytes for a composite font that names none). Without one, a simple font is read by its /Encoding:
    WinAnsiEncoding, MacRomanEncoding, StandardEncoding, and /Differences with the common glyph names. What
    is not known falls back to Latin-1. A composite font without a map is read when its /Encoding says its
    codes are UCS-2 or UTF-16, and otherwise not at all;
  * where each run is drawn, by the text and page matrices and the widths the font gives (/Widths, /W, /DW),
    to put a space or a newline between two runs: a gap wider than WORD_GAP of the font size on one line is a
    space (so a large negative number in a TJ array is), a run more than LINE_GAP of the font size off the
    line of the one before starts a new line, and so does a new page.

What is not read, and what is read wrongly:

  * an encrypted file (/Encrypt in a trailer or a cross-reference stream): its strings and streams cannot be
    read without the key, so `not_read` says so and no text is given;
  * text in images, in annotations and form fields and their appearance streams, in the document's
    information and metadata, in bookmarks, in files carried inside, and the replacement text of marked
    content (/ActualText);
  * text hidden behind an image or another drawing, text placed outside the page's box or clipped away, and
    text made small by the text matrix or the page matrix and not by `Tf`: all of that lands in `shown`. A
    font of size 1 that a matrix scales up is not "under 1 unit" and is read as shown, which is right; a font
    under 1 that a matrix scales up to a size one can read lands in `unseen`, which is wrong and rare;
  * white text over a dark box, which a reader sees, lands in `unseen` too: what is under the text is not
    looked at. So does the text that character recognition lays over the image of a scanned page, which is
    drawn in mode 3: a reader sees the same words in the image. Text in a pattern, an indexed or a separation
    colour is taken as seen;
  * a font whose codes cannot be turned into characters: a composite font with no /ToUnicode map, and a
    simple font whose /Differences use glyph names this module does not know. The strings drawn in them are
    counted in `undecoded`; of a simple font the Latin-1 reading of the known codes is still given;
  * a font with no widths in the file (the 14 standard fonts may have none) is taken to be half its size wide
    per character, so text placed letter by letter in such a font comes out with spaces between the letters;
  * a stream packed with any other filter (the image filters, /Crypt) and a predictor of an unknown kind:
    that stream is not read, and `not_read` says so when the stream was to be read for text.

The bounds: at most `max_streams` streams are unpacked (content, forms, object streams and the maps of
fonts), of each at most `max_stream_bytes`, of all together at most `max_unpacked_bytes` (a form drawn again
counts again), and at most `max_chars` characters are handed back in the two texts together. They are kept by
reading, whatever sizes the file claims. The objects kept are bounded by MAX_OBJECT_ITEMS, forms by
MAX_FORM_DEPTH and MAX_FORM_DRAWS. What is held in memory while reading is a multiple of these bounds and of
the file's size, not of any size the file claims. Nothing is written, nothing is run, and `read` does not
raise on a broken, cut or hostile file: it gives what it could read and says in `not_read` what stopped it.

This is a best-effort reader written from the published description of the PDF format (ISO 32000-1), not a
PDF library and not a renderer. Empty texts say that this reader found no text, not that the file has none.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
import struct
import zlib
from bisect import bisect_right
from dataclasses import dataclass
from itertools import islice
from typing import Any

MAX_OBJECT_ITEMS = 2_000_000  # names, numbers, strings, arrays and dictionaries kept of the file's objects
MAX_NESTING = 64  # arrays and dictionaries within one another
MAX_IN_OBJECT_STREAM = 100_000  # objects read from one object stream
MAX_STRING_BYTES = 1024 * 1024  # of one string with escapes or parentheses in it, in an object of the file
MAX_FILTERS = 8  # filters on one stream
MAX_FORM_DEPTH = 12  # forms drawn within forms
MAX_FORM_DRAWS = 20_000  # times a form is drawn, in the whole file
MAX_SAVED_STATES = 256  # graphics states saved with q and not yet restored
MAX_OPERANDS = 4096  # values before an operator and outside an array, after which the oldest are dropped
WORD_GAP = 0.17  # of the font size: a gap wider than this between two runs on one line is read as a space
LINE_GAP = 0.5  # of the font size: a run further than this off the line of the run before starts a new line
WHITE = 0.98  # a colour is white when each of its parts is at least this near to white
TINY_FONT = 1.0  # a font size under this is not seen

_SPACE = rb"\x00\t\n\x0c\r "
_REGULAR = rb"[^\x00\t\n\x0c\r ()<>\[\]{}/%]"
# One token of an object or of a content stream, after any white space. Which group matched says what it is:
# 1 a number, 2 a name, 3 a string in parentheses with no escape and none nested, 4 a string in hex, 5 a
# delimiter, 6 a word (an operator, or true, false, null, obj ...), 7 a comment. No part of it can be matched
# in two ways, so it reads any input in one pass.
_TOKEN = re.compile(
    rb"[" + _SPACE + rb"]*(?:"
    rb"([+-]?(?:\d+\.?\d*|\.\d+))(?!" + _REGULAR + rb")"
    rb"|/(" + _REGULAR + rb"*)"
    rb"|\(([^()\\]*)\)"
    rb"|<([0-9A-Fa-f" + _SPACE + rb"]*)>"
    rb"|(<<|>>|[\[\](){}<>])"
    rb"|(" + _REGULAR + rb"+)"
    rb"|(%[^\r\n]*))")
_OBJECT = re.compile(rb"(?<![0-9])(\d{1,10})[" + _SPACE + rb"]{1,32}\d{1,5}[" + _SPACE + rb"]{1,32}obj(?![A-Za-z])"
                     rb"|trailer")
_REFERENCE = re.compile(rb"[" + _SPACE + rb"]{1,32}\d{1,5}[" + _SPACE + rb"]{1,32}R(?!" + _REGULAR + rb")")
_STREAM_START = re.compile(rb"[" + _SPACE + rb"]{0,64}stream(?:\r\n|\n|\r)?")
_STREAM_END = re.compile(rb"[" + _SPACE + rb"]{0,16}endstream")
_INLINE_IMAGE_END = re.compile(rb"[" + _SPACE + rb"]EI(?!" + _REGULAR + rb")")
_STRING_MARK = re.compile(rb"[()\\]")
_STRING_ESCAPE = re.compile(rb"\\([0-7]{1,3}|\r\n|[\x00-\xff])")
_HEX_RUN = re.compile(rb"[0-9A-Fa-f" + _SPACE + rb"]*")
_NOT_HEX = re.compile(rb"[^0-9A-Fa-f]+")
_NOT_BASE85 = re.compile(rb"[^!-u]+")
_NAME_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
_WHOLE_NUMBER = re.compile(rb"\d{1,12}")
_UNICODE_GLYPH = re.compile(r"uni((?:[0-9A-Fa-f]{4}){1,8})|u([0-9A-Fa-f]{4,6})")
_UNICODE_CODES = re.compile(r"Uni[A-Za-z0-9]*-(?:UCS2|UTF16)-[HV]")
_ESCAPED = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f", b"\n": b"", b"\r": b"", b"\r\n": b""}
_IDENTITY = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
_CHUNK = 64 * 1024

# The characters of the glyph names a font's /Differences may use: those of the three Latin encodings, the
# Greek letters, and what glyph() works out (uniXXXX, uXXXX, Cyrillic afiiNNNNN, a_b ligatures, name.ending).
_ASCII_NAMES = (
    "space exclam quotedbl numbersign dollar percent ampersand quotesingle parenleft parenright asterisk plus "
    "comma hyphen period slash zero one two three four five six seven eight nine colon semicolon less equal "
    "greater question at").split()  # codes 0x20 to 0x40
_LATIN_NAMES = (
    "exclamdown cent sterling currency yen brokenbar section dieresis copyright ordfeminine guillemotleft "
    "logicalnot sfthyphen registered macron degree plusminus twosuperior threesuperior acute mu paragraph "
    "periodcentered cedilla onesuperior ordmasculine guillemotright onequarter onehalf threequarters "
    "questiondown Agrave Aacute Acircumflex Atilde Adieresis Aring AE Ccedilla Egrave Eacute Ecircumflex "
    "Edieresis Igrave Iacute Icircumflex Idieresis Eth Ntilde Ograve Oacute Ocircumflex Otilde Odieresis "
    "multiply Oslash Ugrave Uacute Ucircumflex Udieresis Yacute Thorn germandbls agrave aacute acircumflex "
    "atilde adieresis aring ae ccedilla egrave eacute ecircumflex edieresis igrave iacute icircumflex "
    "idieresis eth ntilde ograve oacute ocircumflex otilde odieresis divide oslash ugrave uacute ucircumflex "
    "udieresis yacute thorn ydieresis").split()  # codes 0xA1 to 0xFF
_GREEK_NAMES = ("Alpha Beta Gamma Delta Epsilon Zeta Eta Theta Iota Kappa Lambda Mu Nu Xi Omicron Pi Rho - Sigma "
                "Tau Upsilon Phi Chi Psi Omega").split()  # U+0391 on; the small letters follow 0x20 after
_GLYPHS: dict[str, str] = {
    "quoteright": "\u2019", "quoteleft": "\u2018", "quotedblleft": "\u201c", "quotedblright": "\u201d",
    "quotesinglbase": "\u201a", "quotedblbase": "\u201e", "endash": "\u2013", "emdash": "\u2014",
    "bullet": "\u2022", "ellipsis": "\u2026", "dagger": "\u2020", "daggerdbl": "\u2021", "perthousand": "\u2030",
    "guilsinglleft": "\u2039", "guilsinglright": "\u203a", "fraction": "\u2044", "florin": "\u0192",
    "fi": "fi", "fl": "fl", "ff": "ff", "ffi": "ffi", "ffl": "ffl", "circumflex": "\u02c6", "tilde": "\u02dc",
    "breve": "\u02d8", "dotaccent": "\u02d9", "ring": "\u02da", "hungarumlaut": "\u02dd", "ogonek": "\u02db",
    "caron": "\u02c7", "dotlessi": "\u0131", "Lslash": "\u0141", "lslash": "\u0142", "OE": "\u0152",
    "oe": "\u0153", "Scaron": "\u0160", "scaron": "\u0161", "Zcaron": "\u017d", "zcaron": "\u017e",
    "Ydieresis": "\u0178", "Euro": "\u20ac", "trademark": "\u2122", "minus": "\u2212", "nbspace": " ",
    "nonbreakingspace": " ", "softhyphen": "\u00ad", "periodinferior": ".", "minute": "\u2032",
    "second": "\u2033", "lessequal": "\u2264", "greaterequal": "\u2265", "notequal": "\u2260",
    "infinity": "\u221e", "approxequal": "\u2248", "partialdiff": "\u2202", "summation": "\u2211",
    "product": "\u220f", "pi": "\u03c0", "integral": "\u222b", "radical": "\u221a", "lozenge": "\u25ca",
    "arrowleft": "\u2190", "arrowup": "\u2191", "arrowright": "\u2192", "arrowdown": "\u2193"}
_GLYPHS.update((name, chr(0x20 + at)) for at, name in enumerate(_ASCII_NAMES))
_GLYPHS.update((name, chr(0xA1 + at)) for at, name in enumerate(_LATIN_NAMES))
_GLYPHS.update((name, chr(0x391 + at)) for at, name in enumerate(_GREEK_NAMES) if name != "-")
_GLYPHS.update((name.lower(), chr(0x3B1 + at)) for at, name in enumerate(_GREEK_NAMES) if name not in ("-", "Mu"))
_GLYPHS.update(zip("bracketleft backslash bracketright asciicircum underscore grave".split(), "[\\]^_`"))
_GLYPHS.update(zip("braceleft bar braceright asciitilde".split(), "{|}~"))
_GLYPHS.update((letter, letter) for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_GLYPHS["sigma1"] = "\u03c2"

# StandardEncoding where it is not ASCII and not Latin-1 (its codes with no glyph are read as Latin-1).
_STANDARD = {
    0x27: "\u2019", 0x60: "\u2018", 0xA4: "\u2044", 0xA6: "\u0192", 0xA8: "\u00a4", 0xA9: "'", 0xAA: "\u201c",
    0xAC: "\u2039", 0xAD: "\u203a", 0xAE: "fi", 0xAF: "fl", 0xB1: "\u2013", 0xB2: "\u2020", 0xB3: "\u2021",
    0xB4: "\u00b7", 0xB7: "\u2022", 0xB8: "\u201a", 0xB9: "\u201e", 0xBA: "\u201d", 0xBC: "\u2026",
    0xBD: "\u2030", 0xC1: "`", 0xC2: "\u00b4", 0xC3: "\u02c6", 0xC4: "\u02dc", 0xC5: "\u00af", 0xC6: "\u02d8",
    0xC7: "\u02d9", 0xC8: "\u00a8", 0xCA: "\u02da", 0xCB: "\u00b8", 0xCD: "\u02dd", 0xCE: "\u02db",
    0xCF: "\u02c7", 0xD0: "\u2014", 0xE1: "\u00c6", 0xE3: "\u00aa", 0xE8: "\u0141", 0xE9: "\u00d8",
    0xEA: "\u0152", 0xEB: "\u00ba", 0xF1: "\u00e6", 0xF5: "\u0131", 0xF8: "\u0142", 0xF9: "\u00f8",
    0xFA: "\u0153", 0xFB: "\u00df"}


@dataclass
class PdfText:
    """What `read` found in a PDF. `not_read` follows the words "this PDF "."""

    shown: str = ""  # text drawn where a reader sees it, in the order of the content streams
    unseen: str = ""  # text drawn where a reader does not see it (the module's description says which)
    streams: int = 0  # content streams whose text operators were read
    undecoded: int = 0  # strings drawn in a font whose codes this module could not turn into characters
    not_read: str | None = None  # why the file, or part of it, was not read


class _Bad(Exception):
    """A value that cannot be read as an object; `at` is where reading stopped."""

    def __init__(self, at: int) -> None:
        super().__init__(at)
        self.at = at


class _Full(Exception):
    """The file holds more object values than MAX_OBJECT_ITEMS."""


class _Stop(Exception):
    """A bound was reached that ends the reading of the file."""


class _Ref:
    """A reference to the object with this number."""

    __slots__ = ("number",)

    def __init__(self, number: int) -> None:
        self.number = number


class _Stream:
    """A stream object: its dictionary and where its bytes are in the file."""

    __slots__ = ("dict", "start", "end")

    def __init__(self, dictionary: dict, start: int, end: int) -> None:
        self.dict = dictionary
        self.start = start
        self.end = end


def _name(raw: bytes) -> str:
    if b"#" in raw:
        raw = _NAME_ESCAPE.sub(lambda found: bytes([int(found.group(1), 16)]), raw)
    return raw.decode("latin-1")


def _escape(found: re.Match[bytes]) -> bytes:
    code = found.group(1)
    known = _ESCAPED.get(code)
    if known is not None:
        return known
    if code[:1] in b"01234567":
        return bytes([int(code, 8) & 0xFF])
    return code


def _unescape(raw: bytes) -> bytes:
    """The bytes of a string in parentheses, its escapes undone."""
    return _STRING_ESCAPE.sub(_escape, raw) if b"\\" in raw else raw


def _string_end(data: bytes, pos: int, end: int) -> int:
    """Where the string in parentheses that opened just before `pos` closes; `end` when it does not."""
    depth = 1
    search = _STRING_MARK.search
    while True:
        found = search(data, pos, end)
        if found is None:
            return end
        at = found.start()
        mark = data[at]
        if mark == 0x5C:  # a backslash takes the next byte with it
            pos = at + 2
        elif mark == 0x28:
            depth += 1
            pos = at + 1
        else:
            depth -= 1
            if depth == 0:
                return at
            pos = at + 1


def _unhex(raw: bytes) -> bytes:
    """The bytes of a string in hex; white space is passed over, and a last single digit counts as its ten."""
    try:
        return binascii.unhexlify(raw)
    except binascii.Error:  # white space in it, or a digit too few
        digits = _NOT_HEX.sub(b"", raw)
        return binascii.unhexlify(digits + b"0" if len(digits) % 2 else digits)


def _number(raw: bytes) -> int | float:
    return float(raw) if b"." in raw or len(raw) > 15 else int(raw)


def _whole(value: Any, default: int) -> int:
    """`value` when it is a whole number; `default` for anything else."""
    return value if type(value) is int else default


def _real(value: Any, default: float) -> float:
    return float(value) if type(value) in (int, float) else default


def _as_dict(items: list) -> dict:
    """The dictionary of the values between "<<" and ">>": each name with the value after it."""
    made: dict = {}
    at = 0
    last = len(items) - 1
    while at < last:
        key = items[at]
        if type(key) is str:
            made[key] = items[at + 1]
            at += 2
        else:
            at += 1
    return made


def _table(codec: str | None) -> list[str]:
    """The characters of the 256 codes of a single-byte encoding: Latin-1 where the encoding has none."""
    made = []
    for code in range(256):
        char = chr(code)
        if codec is not None:
            try:
                char = bytes([code]).decode(codec)
            except UnicodeDecodeError:
                pass
        made.append(char)
    return made


_LATIN = _table(None)
_STANDARD_TABLE = [_STANDARD.get(code, char) for code, char in enumerate(_LATIN)]
_ENCODINGS = {"WinAnsiEncoding": _table("cp1252"), "MacRomanEncoding": _table("mac_roman"),
              "StandardEncoding": _STANDARD_TABLE}
_CYRILLIC = re.compile(r"afii(100\d\d)")


def _glyph_part(name: str) -> str | None:
    known = _GLYPHS.get(name)
    if known is not None:
        return known
    found = _UNICODE_GLYPH.fullmatch(name)
    if found:
        digits = found.group(1) or found.group(2)
        step = 4 if found.group(1) else len(digits)
        codes = [int(digits[at:at + step], 16) for at in range(0, len(digits), step)]
        if all(code < 0x110000 and not 0xD800 <= code < 0xE000 for code in codes):
            return "".join(map(chr, codes))
        return None
    found = _CYRILLIC.fullmatch(name)
    if found:
        number = int(found.group(1))
        for first, last, start in ((10017, 10022, 0x410), (10023, 10023, 0x401), (10024, 10049, 0x416),
                                   (10065, 10070, 0x430), (10071, 10071, 0x451), (10072, 10097, 0x436)):
            if first <= number <= last:
                return chr(start + number - first)
    return None


def _glyph(name: str) -> str | None:
    """The characters a glyph name stands for; None for a name this module does not know."""
    known = _GLYPHS.get(name)
    if known is not None or len(name) > 64:
        return known
    name = name.split(".", 1)[0]  # "a.sc", "one.oldstyle": the letter before the ending
    if "_" not in name:
        return _glyph_part(name)
    parts = [_glyph_part(part) for part in name.split("_")]  # "f_f_i": the letters of a ligature
    return None if None in parts else "".join(part for part in parts if part is not None)


def _unpredict(data: bytes, parms: dict) -> bytes | None:
    """What a stream held before a predictor was applied to it; None for a predictor that is not undone."""
    predictor = parms.get("Predictor")
    if predictor is None or predictor == 1:
        return data
    colors, bits, columns = parms.get("Colors", 1), parms.get("BitsPerComponent", 8), parms.get("Columns", 1)
    if (type(predictor) is not int or type(colors) is not int or type(bits) is not int or type(columns) is not int
            or not 1 <= colors <= 32 or bits not in (1, 2, 4, 8, 16) or not 1 <= columns <= 1 << 20):
        return None
    step = (colors * bits + 7) // 8  # bytes of one sample of every colour
    width = min((colors * bits * columns + 7) // 8, max(len(data), 1))  # bytes of one row, or all there are
    if predictor == 2:  # TIFF: each byte holds its difference from the one a sample before
        if bits != 8:
            return None
        out = bytearray(data)
        for start in range(0, len(out), width):
            for at in range(start + step, min(start + width, len(out))):
                out[at] = (out[at] + out[at - step]) & 0xFF
        return bytes(out)
    if not 10 <= predictor <= 15:
        return None
    out = bytearray()
    above = bytes(width)
    for start in range(0, len(data), width + 1):  # PNG: each row starts with a byte that says how it was made
        kind = data[start]
        row = bytearray(data[start + 1:start + 1 + width])
        if kind == 1:
            for at in range(step, len(row)):
                row[at] = (row[at] + row[at - step]) & 0xFF
        elif kind == 2:
            row = bytearray((byte + over) & 0xFF for byte, over in zip(row, above))
        elif kind == 3:
            for at in range(len(row)):
                left = row[at - step] if at >= step else 0
                row[at] = (row[at] + ((left + above[at]) >> 1)) & 0xFF
        elif kind == 4:
            for at in range(len(row)):
                left = row[at - step] if at >= step else 0
                over = above[at]
                corner = above[at - step] if at >= step else 0
                guess = left + over - corner
                by_left, by_over, by_corner = abs(guess - left), abs(guess - over), abs(guess - corner)
                near = left if by_left <= by_over and by_left <= by_corner else over if by_over <= by_corner else corner
                row[at] = (row[at] + near) & 0xFF
        out += row
        above = bytes(row) + bytes(width - len(row))
    return bytes(out)


def _inflate(data: bytes | memoryview, limit: int, parms: dict) -> tuple[bytes, bool] | None:
    """FlateDecode: at most `limit` bytes of what the stream unpacks to, and whether there was more."""
    unpacker = zlib.decompressobj()
    out = bytearray()
    cut = False
    view = memoryview(data)
    try:
        for start in range(0, len(view), _CHUNK):
            piece: bytes | memoryview = view[start:start + _CHUNK]
            while len(piece) and not cut:
                out += unpacker.decompress(piece, limit + 1 - len(out))  # bounded by reading
                cut = len(out) > limit
                piece = unpacker.unconsumed_tail
            if cut or unpacker.eof:
                break
    except zlib.error:
        pass  # cut short or damaged: what unpacked before the damage is read
    del out[limit:]
    plain = _unpredict(bytes(out), parms)
    return None if plain is None else (plain, cut)


def _unlzw(data: bytes | memoryview, limit: int, parms: dict) -> tuple[bytes, bool] | None:
    """LZWDecode: codes of 9 to 12 bits, the high bit first; 256 clears the table and 257 ends the data."""
    early = 0 if parms.get("EarlyChange", 1) == 0 else 1
    table = [bytes([code]) for code in range(256)] + [b"", b""]
    out = bytearray()
    width, held, bits = 9, 0, 0
    before = b""
    cut = len(data) > 2 * limit + 1024  # each code gives a byte or more, so more input than this is more output
    for byte in bytes(data[:2 * limit + 1024]):
        held = (held << 8) | byte
        bits += 8
        if bits < width:
            continue
        bits -= width
        code = held >> bits
        held &= (1 << bits) - 1
        if code == 256:
            del table[258:]
            width = 9
            before = b""
            continue
        if code == 257:
            cut = False
            break
        if not before:
            if code > 257:
                break
            entry = table[code]
        elif code < len(table):
            entry = table[code]
            if len(table) < 4096:
                table.append(before + entry[:1])
        elif code == len(table) and code < 4096:
            entry = before + before[:1]
            table.append(entry)
        else:
            break
        out += entry
        before = entry
        if len(out) > limit:
            cut = True
            break
        size = len(table) + early
        width = 12 if size >= 2048 else 11 if size >= 1024 else 10 if size >= 512 else 9
    del out[limit:]
    plain = _unpredict(bytes(out), parms)
    return None if plain is None else (plain, cut)


def _unhex_stream(data: bytes | memoryview, limit: int, parms: dict) -> tuple[bytes, bool] | None:
    """ASCIIHexDecode: pairs of hex digits up to ">"."""
    raw = bytes(data[:4 * limit + 1024])
    cut = len(data) > len(raw)
    end = raw.find(b">")
    if end != -1:
        raw, cut = raw[:end], False
    digits = _NOT_HEX.sub(b"", raw)
    if len(digits) > 2 * limit:
        digits, cut = digits[:2 * limit], True
    return _unhex(digits), cut


def _unbase85(data: bytes | memoryview, limit: int, parms: dict) -> tuple[bytes, bool] | None:
    """ASCII85Decode: five characters for four bytes, "z" for four zero bytes, up to "~>"."""
    raw = bytes(data[:2 * limit + 1024]).lstrip(_SPACE_BYTES)
    cut = len(data) > 2 * limit + 1024
    if raw.startswith(b"<~"):
        raw = raw[2:]
    end = raw.find(b"~")
    if end != -1:
        raw, cut = raw[:end], False
    zeros = limit // 4 + 1  # more "z" than this give more than `limit` bytes by themselves
    if raw.count(b"z") > zeros:
        raw, cut = b"z".join(raw.split(b"z", zeros)[:zeros]), True
    raw = _NOT_BASE85.sub(b"", raw.replace(b"z", b"!!!!!"))
    room = 5 * (limit // 4 + 1)
    if len(raw) > room:
        raw, cut = raw[:room], True
    try:
        out = base64.a85decode(raw)
    except ValueError:  # five characters that stand for more than four bytes can hold
        return None
    return out[:limit], cut or len(out) > limit


def _unrun(data: bytes | memoryview, limit: int, parms: dict) -> tuple[bytes, bool] | None:
    """RunLengthDecode: a length byte, then that many bytes as they are or one byte to repeat; 128 ends it."""
    raw = bytes(data[:2 * limit + 1024])
    cut = len(data) > len(raw)
    out = bytearray()
    at = 0
    while at < len(raw):
        length = raw[at]
        if length == 128:
            cut = False
            break
        if length < 128:
            out += raw[at + 1:at + 2 + length]
            at += 2 + length
        else:
            out += raw[at + 1:at + 2] * (257 - length)
            at += 2
        if len(out) > limit:
            cut = True
            break
    del out[limit:]
    return bytes(out), cut


_SPACE_BYTES = b"\x00\t\n\x0c\r "
_FILTERS = {"FlateDecode": _inflate, "Fl": _inflate, "LZWDecode": _unlzw, "LZW": _unlzw,
            "ASCIIHexDecode": _unhex_stream, "AHx": _unhex_stream, "ASCII85Decode": _unbase85, "A85": _unbase85,
            "RunLengthDecode": _unrun, "RL": _unrun}


def _utf16(raw: bytes) -> str:
    """The characters a /ToUnicode map gives for a code: UTF-16, the high byte first."""
    if len(raw) == 1:
        return chr(raw[0]).replace("\x00", "")
    return raw[:len(raw) - len(raw) % 2].decode("utf-16-be", "replace").replace("\x00", "")


def _stepped(text: str, by: int) -> str:
    """The characters of a range's first code, its last character moved on by `by`."""
    last = ord(text[-1]) + by
    return text[:-1] + (chr(last) if last < 0x110000 and not 0xD800 <= last < 0xE000 else "\ufffd")


class _Map:
    """A /ToUnicode map: the lengths of its codes, and the characters of single codes and of ranges."""

    __slots__ = ("spans", "chars", "starts", "ranges")

    def __init__(self) -> None:
        self.spans: list[tuple[int, int, int]] = []  # bytes of a code, and its lowest and highest value
        self.chars: dict[int, str] = {}
        self.starts: list[int] = []
        self.ranges: list[tuple[int, int, str]] = []  # first code, last code, the characters of the first

    def char(self, code: int) -> str | None:
        known = self.chars.get(code)
        if known is None and self.starts:
            at = bisect_right(self.starts, code) - 1
            if at >= 0 and code <= self.ranges[at][1]:
                known = _stepped(self.ranges[at][2], code - self.ranges[at][0])
        return known

    def add(self, section: bytes, values: list) -> None:
        if section == b"begincodespacerange":
            for at in range(0, len(values) - 1, 2):
                low, high = values[at], values[at + 1]
                if (type(low) is bytes and type(high) is bytes and 1 <= len(low) == len(high) <= 4
                        and len(self.spans) < 16):
                    self.spans.append((len(low), int.from_bytes(low, "big"), int.from_bytes(high, "big")))
        elif section == b"beginbfchar":
            for at in range(0, len(values) - 1, 2):
                code, text = values[at], values[at + 1]
                if type(code) is bytes and 1 <= len(code) <= 4:
                    if type(text) is bytes:
                        self.chars[int.from_bytes(code, "big")] = _utf16(text)
                    elif type(text) is str:
                        self.chars[int.from_bytes(code, "big")] = _glyph(text) or ""
        else:
            for at in range(0, len(values) - 2, 3):
                low, high, first = values[at], values[at + 1], values[at + 2]
                if type(low) is not bytes or type(high) is not bytes or not 1 <= len(low) <= 4 or len(high) > 4:
                    continue
                start, stop = int.from_bytes(low, "big"), int.from_bytes(high, "big")
                if type(first) is list:
                    for code, text in zip(range(start, stop + 1), first):
                        if type(text) is bytes:
                            self.chars[code] = _utf16(text)
                elif type(first) is bytes and stop >= start:
                    text = _utf16(first)
                    if text:
                        self.ranges.append((start, stop, text))


def _read_map(data: bytes) -> _Map | None:
    """The /ToUnicode map in an unpacked stream; None when it maps nothing."""
    made = _Map()
    section = b""
    values: list = []
    inner: list | None = None
    pos = 0
    match = _TOKEN.match
    while True:
        found = match(data, pos)
        if found is None:
            break
        kind = found.lastindex
        pos = found.end()
        if kind == 6:
            word = found.group(6)
            if word in (b"begincodespacerange", b"beginbfchar", b"beginbfrange"):
                section, values, inner = word, [], None
            elif section and word.startswith(b"end"):
                made.add(section, values)
                section, values, inner = b"", [], None
        elif kind == 5:
            mark = found.group(5)
            if mark == b"(":
                pos = _string_end(data, pos, len(data)) + 1
            elif section and mark == b"[":
                inner = []
            elif section and mark == b"]" and inner is not None:
                values.append(inner)
                inner = None
        elif section and (kind == 4 or kind == 2):
            value = _unhex(found.group(4)) if kind == 4 else _name(found.group(2))
            (values if inner is None else inner).append(value)
    if not made.chars and not made.ranges:
        return None
    made.ranges.sort(key=lambda entry: entry[0])
    made.starts = [entry[0] for entry in made.ranges]
    return made


class _Font:
    """How the codes of one font are read: the characters they stand for, and how far each moves the pen."""

    __slots__ = ("table", "unknown", "widths", "exact", "size", "spans", "map", "codec", "default", "wide",
                 "wide_starts", "found", "seen")

    def __init__(self) -> None:
        self.table: dict[int, str] | None = None  # of a simple font: the characters of each of its 256 codes
        self.unknown: frozenset[int] = frozenset()  # of a simple font: the codes with no known character
        self.widths: list[float] = []  # of a simple font: the width of each code, in units of the font size
        self.exact = False  # whether the widths are the font's own and not a guess
        self.size = 2  # of a composite font: bytes of a code; 0 when `spans` say it code by code
        self.spans: list[tuple[int, int, int]] = []
        self.map: _Map | None = None
        self.codec: str | None = None  # of a composite font whose codes are Unicode themselves
        self.default = 1.0  # of a composite font: the width of a code that `wide` does not name
        self.wide: list[tuple[int, int, Any]] = []  # first code, last code, one width or a list of them
        self.wide_starts: list[int] = []
        self.found: dict[int, float] = {}  # widths looked up before
        self.seen: dict[bytes, tuple[str, float, int, int, bool]] = {}  # short strings read before

    def read(self, raw: bytes) -> tuple[str, float, int, int, bool]:
        """Of a string drawn in this font: its characters, its width in units of the font size before the
        text state's spacing, how many codes and how many one-byte spaces it holds, and whether a code in it
        could not be turned into a character."""
        known = self.seen.get(raw)
        if known is None:
            known = self._read(raw)
            if len(raw) <= 16 and len(self.seen) < 20_000:
                self.seen[raw] = known
        return known

    def _read(self, raw: bytes) -> tuple[str, float, int, int, bool]:
        table = self.table
        if table is not None:
            missed = bool(self.unknown) and not self.unknown.isdisjoint(raw)
            return (raw.decode("latin-1").translate(table), sum(map(self.widths.__getitem__, raw)), len(raw),
                    raw.count(b" "), missed)
        codes = self._codes(raw)
        missed = False
        if self.codec is not None:
            text = raw[:len(raw) - len(raw) % 2].decode(self.codec, "replace")
        elif self.map is None:
            text, missed = "", bool(codes)
        else:
            char = self.map.char
            parts = []
            for code in codes:
                known = char(code)
                if known is None:
                    known, missed = "\ufffd", True
                parts.append(known)
            text = "".join(parts)
        return text, self._width(codes), len(codes), 0, missed

    def _codes(self, raw: bytes) -> list[int] | tuple[int, ...] | bytes:
        size = self.size
        if size == 2:
            return struct.unpack(f">{len(raw) // 2}H", raw[:len(raw) - len(raw) % 2])
        if size == 1:
            return raw
        if size:
            return [int.from_bytes(raw[at:at + size], "big") for at in range(0, len(raw) - size + 1, size)]
        codes = []
        at = 0
        while at < len(raw):
            for length, low, high in self.spans:
                code = int.from_bytes(raw[at:at + length], "big")
                if at + length <= len(raw) and low <= code <= high:
                    break
            else:
                length = self.spans[0][0]
                code = int.from_bytes(raw[at:at + length], "big")
            codes.append(code)
            at += length
        return codes

    def _width(self, codes: list[int] | tuple[int, ...] | bytes) -> float:
        if not self.wide:
            return self.default * len(codes)
        total = 0.0
        found = self.found
        for code in codes:
            width = found.get(code)
            if width is None:
                width = self.default
                at = bisect_right(self.wide_starts, code) - 1
                if at >= 0 and code <= self.wide[at][1]:
                    value = self.wide[at][2]
                    width = value[code - self.wide[at][0]] if type(value) is list else value
                if len(found) < 70_000:
                    found[code] = width
            total += width
        return total


def _simple_font(table: list[str], unknown: set[int], widths: list[float], exact: bool) -> _Font:
    made = _Font()
    made.table = dict(enumerate(table))
    made.unknown = frozenset(unknown)
    made.widths = widths
    made.exact = exact
    return made


def _no_glyph(table: list[str]) -> set[int]:
    """The codes of an encoding that stand for a control character and not for a glyph: they are read as
    nothing (a tab or a line end as a space), and counted as not read."""
    unknown = set()
    for code, char in enumerate(table):
        if len(char) == 1 and (char < " " or "\x7f" <= char < "\xa0"):
            table[code] = " " if char in "\t\n\r" else ""
            if char not in "\t\n\r":
                unknown.add(code)
    return unknown


def _plain_font() -> _Font:
    """The font for text drawn in a font the file does not give: Latin-1, each character half its size wide."""
    table = list(_LATIN)
    return _simple_font(table, _no_glyph(table), [0.5] * 256, False)


class _State:
    """The graphics state that q saves and Q restores, as far as it says where text is drawn and whether it
    is seen. A colour space is 1 for grey, 3 for RGB, 4 for CMYK and 0 for any other."""

    __slots__ = ("ctm", "font", "size", "mode", "spacing", "word", "scale", "leading", "fill_space", "fill_white",
                 "fill_clear", "stroke_space", "stroke_white", "stroke_clear")

    def __init__(self) -> None:
        self.ctm = _IDENTITY  # the page's matrix (cm)
        self.font: _Font | None = None
        self.size = 0.0  # Tf
        self.mode = 0  # Tr
        self.spacing = 0.0  # Tc
        self.word = 0.0  # Tw
        self.scale = 1.0  # Tz, as a part of 1
        self.leading = 0.0  # TL
        self.fill_space = 1
        self.fill_white = False
        self.fill_clear = False  # an opacity of nearly nothing (gs with /ca)
        self.stroke_space = 1
        self.stroke_white = False
        self.stroke_clear = False  # gs with /CA

    def copy(self) -> _State:
        made = _State.__new__(_State)
        made.ctm, made.font, made.size, made.mode = self.ctm, self.font, self.size, self.mode
        made.spacing, made.word, made.scale, made.leading = self.spacing, self.word, self.scale, self.leading
        made.fill_space, made.fill_white, made.fill_clear = self.fill_space, self.fill_white, self.fill_clear
        made.stroke_space, made.stroke_white = self.stroke_space, self.stroke_white
        made.stroke_clear = self.stroke_clear
        return made


class _Text:
    """One of the two texts as it grows: its pieces, and where on the page its last run ended."""

    __slots__ = ("joined", "parts", "x", "y", "begun", "blank", "ended", "fresh")

    def __init__(self) -> None:
        self.joined: list[str] = []  # the pieces before `parts`, joined 4096 at a time
        self.parts: list[str] = []
        self.x = 0.0
        self.y = 0.0
        self.begun = False  # whether it holds any text
        self.blank = True  # whether it ends in white space
        self.ended = False  # whether it ends in a newline
        self.fresh = False  # whether a new page began since its last run

    def add(self, piece: str) -> None:
        self.parts.append(piece)
        self.begun = True
        self.blank = piece[-1].isspace()
        self.ended = piece[-1] == "\n"
        if len(self.parts) >= 4096:
            self.joined.append("".join(self.parts))
            del self.parts[:]

    def whole(self) -> str:
        return "".join(self.joined) + "".join(self.parts)


_OPERATORS = frozenset((
    b"BT", b"ET", b"Tf", b"Tj", b"TJ", b"'", b'"', b"Td", b"TD", b"Tm", b"T*", b"Tc", b"Tw", b"Tz", b"TL", b"Tr",
    b"q", b"Q", b"cm", b"gs", b"Do", b"g", b"rg", b"k", b"G", b"RG", b"K", b"cs", b"CS", b"sc", b"scn", b"SC",
    b"SCN", b"ID"))
_NOT_CONTENT = ("XRef", "ObjStm", "Metadata", "EmbeddedFile", "Font", "FontDescriptor", "CMap")
_SPACES = {"DeviceGray": 1, "DeviceRGB": 3, "DeviceCMYK": 4}  # the colour spaces `cs` may name themselves
_SPACE_FAMILIES = {**_SPACES, "CalGray": 1, "CalRGB": 3}  # and those the resources may give under a name
_STANDARD_FONTS = frozenset((
    "Helvetica", "Helvetica-Bold", "Helvetica-Oblique", "Helvetica-BoldOblique", "Courier", "Courier-Bold",
    "Courier-Oblique", "Courier-BoldOblique", "Times-Roman", "Times-Bold", "Times-Italic", "Times-BoldItalic"))
_NOT_PLAIN = re.compile(r"[^A-Za-z0-9]")


def _times(first: tuple, second: tuple) -> tuple:
    """The matrix that does what `first` does and then what `second` does."""
    a, b, c, d, e, f = first
    g, h, i, j, k, m = second
    return (a * g + b * i, a * h + b * j, c * g + d * i, c * h + d * j, e * g + f * i + k, e * h + f * j + m)


def _moved(line: tuple, x: float, y: float) -> tuple:
    """The text matrix `line`, moved by x and y of its own units."""
    a, b, c, d, e, f = line
    return (a, b, c, d, x * a + y * c + e, x * b + y * d + f)


def _six(operands: list) -> tuple | None:
    """The six numbers of a matrix at the end of the operands; None when they are not there."""
    if len(operands) < 6:
        return None
    six = tuple(operands[-6:])
    return six if all(type(value) is float for value in six) else None


def _white(space: int, operands: list) -> bool:
    """Whether the colour these operands set in a colour space of this kind is white."""
    if not space or len(operands) != space or not all(type(value) is float for value in operands):
        return False
    if space == 4:
        return all(value <= 1 - WHITE for value in operands)
    return all(value >= WHITE for value in operands)


class _Reader:
    """One reading of one file."""

    def __init__(self, data: bytes, max_streams: int, max_stream_bytes: int, max_unpacked_bytes: int,
                 max_chars: int) -> None:
        self.data = data
        self.result = PdfText()
        self.max_streams = max(max_streams, 0)
        self.max_stream_bytes = max(max_stream_bytes, 0)
        self.max_unpacked_bytes = max(max_unpacked_bytes, 0)
        self.max_chars = max(max_chars, 0)
        self.streams_left = self.max_streams
        self.unpacked_left = self.max_unpacked_bytes
        self.chars_left = self.max_chars
        self.items = 0
        self.objects: dict[int, Any] = {}  # by number: a value, or a _Stream
        self.placed: dict[int, int] = {}  # by number: where in the file the object was written
        self.streams: list[_Stream] = []  # in the order of the file
        self.trailers: list[dict] = []  # the trailers and the dictionaries of cross-reference streams
        self.fonts: dict[int, _Font] = {}  # by the id() of the font's dictionary, which `objects` keeps alive
        self.forms: dict[_Stream, bytes] = {}  # the unpacked content of the forms drawn so far
        self.draws = 0
        self.shown = _Text()
        self.unseen = _Text()
        self.state = _State()
        self.saved: list[_State] = []
        self.moved = True  # whether an operator placed the text anew since the last string was drawn
        self.plain = _plain_font()

    def note(self, reason: str) -> None:
        """Keeps the first reason why something was not read."""
        if self.result.not_read is None:
            self.result.not_read = reason

    # ---- objects --------------------------------------------------------------------------------------------

    def parse(self, data: bytes, pos: int, end: int) -> tuple[Any, int]:
        """The object written at `pos`, and where it ends. A name is a str, a string is bytes. Raises _Bad
        for what is no object, and _Full when the file's objects hold more values than are kept."""
        match = _TOKEN.match
        outer: list[tuple[list | None, bool]] = []
        inside: list | None = None  # the array or dictionary being read; None before and after the outermost
        while True:
            found = match(data, pos, end)
            if found is None:
                raise _Bad(end)
            kind = found.lastindex
            pos = found.end()
            if kind == 7:
                continue
            self.items += 1
            if self.items > MAX_OBJECT_ITEMS:
                raise _Full
            value: Any
            if kind == 1:
                value = _number(found.group(1))
                if inside is None and type(value) is int:
                    tail = _REFERENCE.match(data, pos, end)
                    if tail:
                        return _Ref(value), tail.end()
            elif kind == 2:
                value = _name(found.group(2))
            elif kind == 3:
                value = found.group(3)
            elif kind == 4:
                value = _unhex(found.group(4))
            elif kind == 6:
                word = found.group(6)
                if (word == b"R" and inside is not None and len(inside) >= 2 and type(inside[-1]) is int
                        and type(inside[-2]) is int):
                    del inside[-1]
                    inside[-1] = _Ref(inside[-1])
                    continue
                if word not in (b"true", b"false", b"null"):
                    raise _Bad(found.start(6))
                value = None if word == b"null" else word == b"true"
            else:
                mark = found.group(5)
                if mark == b"[" or mark == b"<<":
                    if len(outer) >= MAX_NESTING:
                        raise _Bad(pos)
                    outer.append((inside, mark == b"<<"))
                    inside = []
                    continue
                if mark == b"]" or mark == b">>":
                    if inside is None or outer[-1][1] != (mark == b">>"):
                        raise _Bad(found.start(5))
                    value = _as_dict(inside) if mark == b">>" else inside
                    inside = outer.pop()[0]
                elif mark == b"(":
                    bound = min(end, pos + MAX_STRING_BYTES)
                    close = _string_end(data, pos, bound)
                    if close >= bound:
                        raise _Bad(close)
                    value = _unescape(data[pos:close])
                    pos = close + 1
                elif mark == b"<":  # a hex string with no end: its digits are taken
                    run = _HEX_RUN.match(data, pos, end)
                    value = _unhex(run.group()) if run else b""
                    pos = run.end() if run else pos
                else:
                    raise _Bad(found.start(5))
            if inside is None:
                return value, pos
            inside.append(value)

    def scan(self) -> None:
        """Finds every "N G obj" and every trailer in the file, from its start to its end, each byte once."""
        data = self.data
        search = _OBJECT.search
        pos = 0
        while True:
            found = search(data, pos)
            if found is None:
                return
            start = found.end()
            try:
                value, pos = self.parse(data, start, len(data))
            except _Bad as bad:
                pos = max(start, bad.at - 32)  # an object may start just before the place that was no value
                continue
            if found.group(1) is None:
                if type(value) is dict:
                    self.trailers.append(value)
                continue
            if type(value) is dict:
                begins = _STREAM_START.match(data, pos)
                if begins:
                    value, pos = self.stream(value, begins.end())
                    self.streams.append(value)
                    if value.dict.get("Type") == "XRef":
                        self.trailers.append(value.dict)
            number = int(found.group(1))
            self.objects[number] = value
            self.placed[number] = found.start()

    def stream(self, dictionary: dict, start: int) -> tuple[_Stream, int]:
        """The stream whose bytes start at `start`, and where the file goes on after it."""
        data = self.data
        length = dictionary.get("Length")
        if type(length) is int and 0 <= length <= len(data) - start:
            ends = _STREAM_END.match(data, start + length)
            if ends:
                return _Stream(dictionary, start, start + length), ends.end()
        end = data.find(b"endstream", start)  # no /Length here, or a wrong one
        if end == -1:
            return _Stream(dictionary, start, len(data)), len(data)
        return _Stream(dictionary, start, end), end + 9

    def get(self, value: Any) -> Any:
        """The value itself, or the object a reference leads to; None when it leads nowhere."""
        for _ in range(16):
            if type(value) is not _Ref:
                return value
            value = self.objects.get(value.number)
        return None

    def dict_of(self, value: Any) -> dict:
        """The dictionary `value` is or leads to, a stream's own included; an empty one for anything else."""
        value = self.get(value)
        if type(value) is _Stream:
            return value.dict
        return value if type(value) is dict else {}

    def object_streams(self) -> None:
        """Reads the objects kept in object streams. One of them stands unless the file writes an object with
        its number after the stream."""
        for stream in self.streams:
            if stream.dict.get("Type") != "ObjStm":
                continue
            content = self.unpack(stream)
            first = _whole(self.get(stream.dict.get("First")), -1)
            if content is None or not 0 <= first <= len(content):
                continue
            count = min(max(_whole(self.get(stream.dict.get("N")), MAX_IN_OBJECT_STREAM), 0), MAX_IN_OBJECT_STREAM)
            numbers = [int(found.group()) for found in islice(_WHOLE_NUMBER.finditer(content, 0, first), 2 * count)]
            pairs = sorted(zip(numbers[1::2], numbers[0::2]))  # where each object starts, and its number
            for index, (offset, number) in enumerate(pairs):
                # Each object is read up to where the next one starts, so no byte is read twice.
                stop = first + pairs[index + 1][0] if index + 1 < len(pairs) else len(content)
                if self.placed.get(number, -1) > stream.start:
                    continue
                try:
                    value, _ = self.parse(content, first + offset, min(stop, len(content)))
                except _Bad:
                    continue
                self.objects[number] = value
                self.placed[number] = stream.start

    # ---- streams --------------------------------------------------------------------------------------------

    def all_spent(self) -> str:
        return (f"unpacks to more than {self.max_unpacked_bytes} bytes of streams in all, so only the first "
                f"{self.max_unpacked_bytes} were read")

    def spent(self) -> None:
        self.note(self.all_spent())
        raise _Stop

    def unpack(self, stream: _Stream) -> bytes | None:
        """What a stream holds with its filters undone, within the bounds; None when it cannot be unpacked.
        Raises _Stop when the bound on all streams is reached."""
        if self.streams_left <= 0:
            self.note(f"holds more than {self.max_streams} streams, so only the first {self.max_streams} were read")
            raise _Stop
        if self.unpacked_left <= 0:
            self.spent()
        self.streams_left -= 1
        limit = min(self.max_stream_bytes, self.unpacked_left)
        about = stream.dict
        names = self.get(about.get("Filter"))
        names = names if type(names) is list else [] if names is None else [names]
        parms = self.get(about.get("DecodeParms", about.get("DP")))
        parms = parms if type(parms) is list else [parms]
        end = stream.end
        length = about.get("Length")
        if type(length) is _Ref:  # the length is in another object, which may come later in the file
            length = self.get(length)
            if (type(length) is int and 0 <= length <= len(self.data) - stream.start
                    and _STREAM_END.match(self.data, stream.start + length)):
                end = stream.start + length
        data: bytes | memoryview = memoryview(self.data)[stream.start:end]
        cut = False
        for index, name in enumerate(names[:MAX_FILTERS + 1]):
            name = self.get(name)
            unpack = _FILTERS.get(name) if type(name) is str and index < MAX_FILTERS else None
            own = self.dict_of(parms[index]) if index < len(parms) else {}
            given = {key: self.get(value) for key, value in own.items()} if len(own) <= 16 else {}
            done = unpack(data, limit, given) if unpack is not None else None
            if done is None:
                label = "/" + _NOT_PLAIN.sub("?", name)[:40] if type(name) is str else "a filter with no name"
                if index >= MAX_FILTERS:
                    label = f"more than {MAX_FILTERS} filters"
                elif unpack is not None:
                    label += ", with a predictor"
                self.note(f"holds a stream whose packing this reader does not undo ({label}), so that stream was "
                          "not read")
                return None
            data, more = done
            cut = cut or more
        if len(data) > limit:
            cut = True
        plain = bytes(data[:limit])
        if cut and limit < self.max_stream_bytes:  # what was left of the bound on all streams cut it
            self.note(self.all_spent())
        elif cut:
            self.note(f"holds a stream that unpacks to more than {self.max_stream_bytes} bytes, so only its first "
                      f"{self.max_stream_bytes} were read")
        self.unpacked_left -= len(plain)
        return plain

    # ---- fonts ----------------------------------------------------------------------------------------------

    def font_of(self, value: Any) -> _Font | None:
        """How the font that `value` is or leads to is read; None when it is no font dictionary."""
        font = self.dict_of(value)
        if not font:
            return None
        made = self.fonts.get(id(font))
        if made is None:
            made = self.fonts[id(font)] = self.make_font(font)
        return made

    def make_font(self, font: dict) -> _Font:
        source = self.get(font.get("ToUnicode"))
        packed = self.unpack(source) if type(source) is _Stream else None
        found = _read_map(packed) if packed is not None else None
        encoding = self.get(font.get("Encoding"))
        if font.get("Subtype") == "Type0":
            return self.composite_font(font, encoding, found)
        base = encoding if type(encoding) is str else self.get(self.dict_of(encoding).get("BaseEncoding"))
        name = self.get(font.get("BaseFont"))
        name = name if type(name) is str else ""
        table = _ENCODINGS.get(base) if type(base) is str else None
        if table is None:  # no encoding named: one of the standard Latin fonts has the standard one
            standard = base is None and font.get("Subtype") != "TrueType" and name.split("+")[-1] in _STANDARD_FONTS
            table = _STANDARD_TABLE if standard else _LATIN
        table = list(table)
        unknown = _no_glyph(table)
        differences = self.get(self.dict_of(encoding).get("Differences"))
        code = None
        for entry in differences if type(differences) is list else ():
            if type(entry) is int:
                code = entry
            elif type(entry) is str and code is not None:
                if 0 <= code < 256:
                    char = _glyph(entry)
                    if char is None:
                        unknown.add(code)
                    else:
                        table[code] = char
                        unknown.discard(code)
                code += 1
        if found is not None:
            for code in range(256):
                char = found.char(code)
                if char is not None:
                    table[code] = char
                    unknown.discard(code)
        scale = 0.001
        if font.get("Subtype") == "Type3":
            matrix = self.get(font.get("FontMatrix"))
            if type(matrix) is list and matrix:
                scale = abs(_real(self.get(matrix[0]), 0.001))
        given = self.get(font.get("Widths"))
        if type(given) is not list:
            return _simple_font(table, unknown, [0.6 if "Courier" in name else 0.5] * 256, False)
        missing = _real(self.get(self.dict_of(font.get("FontDescriptor")).get("MissingWidth")), 0.0) * scale
        widths = [missing] * 256
        for code, width in zip(range(_whole(self.get(font.get("FirstChar")), 0), 256), given):
            width = self.get(width)
            if code >= 0 and type(width) in (int, float):
                widths[code] = float(width) * scale
        return _simple_font(table, unknown, widths, True)

    def composite_font(self, font: dict, encoding: Any, found: _Map | None) -> _Font:
        made = _Font()
        made.map = found
        descendants = self.get(font.get("DescendantFonts"))
        child = self.dict_of(descendants[0]) if type(descendants) is list and descendants else {}
        made.default = _real(self.get(child.get("DW")), 1000.0) / 1000
        identity = type(encoding) is str and encoding in ("Identity-H", "Identity-V")
        made.exact = identity  # with any other encoding a code is not the number its width is listed under
        if found is None and type(encoding) is str and _UNICODE_CODES.fullmatch(encoding):
            made.codec = "utf-16-be"
        elif found is not None and not identity and found.spans:
            made.spans = sorted(found.spans)
            sizes = {span[0] for span in made.spans}
            made.size = sizes.pop() if len(sizes) == 1 else 0
        entries = self.get(child.get("W"))
        entries = entries if type(entries) is list else []
        at = 0
        while at + 1 < len(entries):
            first, second = self.get(entries[at]), self.get(entries[at + 1])
            if type(first) is not int:
                at += 1
            elif type(second) is list:
                widths = [_real(self.get(width), 0.0) / 1000 for width in second]
                made.wide.append((first, first + len(widths) - 1, widths))
                at += 2
            elif type(second) is int and at + 2 < len(entries):
                width = _real(self.get(entries[at + 2]), 1000.0) / 1000
                made.wide.append((first, second, width))
                at += 3
            else:
                break
        made.wide.sort(key=lambda entry: entry[0])
        made.wide_starts = [entry[0] for entry in made.wide]
        return made

    def space(self, resources: dict, name: str) -> int:
        """The kind of the colour space with this name: 1 grey, 3 RGB, 4 CMYK, 0 any other."""
        kind = _SPACES.get(name)
        if kind is not None:
            return kind
        value = self.get(self.dict_of(resources.get("ColorSpace")).get(name))
        if type(value) is str:
            return _SPACE_FAMILIES.get(value, 0)
        if type(value) is list and value:
            family = self.get(value[0])
            if family == "ICCBased" and len(value) > 1:
                parts = self.get(self.dict_of(value[1]).get("N"))
                return parts if type(parts) is int and parts in (1, 3, 4) else 0
            return _SPACE_FAMILIES.get(family, 0) if type(family) is str else 0
        return 0

    # ---- pages ----------------------------------------------------------------------------------------------

    def pages(self) -> bool:
        """Reads the pages of the page tree in their order; False when no tree leads to a page."""
        root: dict = {}
        for trailer in reversed(self.trailers):
            root = self.dict_of(trailer.get("Root"))
            if "Pages" in root:
                break
        if "Pages" not in root:  # no trailer, as in a file cut short: the catalogue written last
            for value in self.objects.values():
                if type(value) is dict and value.get("Type") == "Catalog" and "Pages" in value:
                    root = value
        top = self.dict_of(root.get("Pages"))
        seen: set[int] = set()
        waiting = [(top, {})] if top else []
        found = False
        while waiting:
            node, inherited = waiting.pop()
            if id(node) in seen:
                continue
            seen.add(id(node))
            resources = self.dict_of(node.get("Resources")) or inherited
            kids = self.get(node.get("Kids"))
            if type(kids) is list:
                for kid in reversed(kids):
                    kid = self.dict_of(kid)
                    if kid:
                        waiting.append((kid, resources))
            elif "Contents" in node or node.get("Type") == "Page":
                found = True
                self.page(node, resources)
        return found

    def page(self, node: dict, resources: dict) -> None:
        contents = self.get(node.get("Contents"))
        parts = []
        for entry in contents if type(contents) is list else [contents]:
            entry = self.get(entry)
            if type(entry) is _Stream:
                content = self.unpack(entry)
                if content is not None:
                    parts.append(content)
                    self.result.streams += 1
        if parts:
            self.begin()
            self.draw(b"\n".join(parts), resources, 0)

    def every_stream(self) -> None:
        """For a file with no page tree to follow: reads every stream that holds text operators, in the order
        of the file, with the fonts of the whole file by their names (the first of two with one name)."""
        fonts: dict = {}
        for value in list(self.objects.values()):
            holder = self.dict_of(value)
            for held in (holder, self.dict_of(holder.get("Resources"))):
                for name, font in self.dict_of(held.get("Font")).items():
                    fonts.setdefault(name, font)
        resources = {"Font": fonts}
        for stream in self.streams:
            about = stream.dict
            if (about.get("Type") in _NOT_CONTENT or about.get("Subtype") == "Image" or "Length1" in about
                    or "FunctionType" in about):
                continue
            content = self.unpack(stream)
            if (content is None or b"BT" not in content or b"begincmap" in content
                    or not (b"Tj" in content or b"TJ" in content)):
                continue
            self.result.streams += 1
            self.begin()
            self.draw(content, resources, MAX_FORM_DEPTH)

    def begin(self) -> None:
        """A new page: the graphics state starts again, and the page's text starts on a new line."""
        self.state = _State()
        self.saved = []
        self.moved = True
        self.shown.fresh = self.unseen.fresh = True

    def form(self, form: _Stream, resources: dict, depth: int) -> None:
        """Draws a form: its content with its own resources, in the state of the content that draws it."""
        if self.draws >= MAX_FORM_DRAWS:
            self.note(f"draws forms more than {MAX_FORM_DRAWS} times, so the forms after that were not read")
            return
        self.draws += 1
        content = self.forms.get(form)
        if content is None:
            content = self.unpack(form)
            if content is None:
                return
            self.forms[form] = content
            self.result.streams += 1
        else:  # drawn before: reading it again counts against the bound on all streams
            if len(content) > self.unpacked_left:
                self.spent()
            self.unpacked_left -= len(content)
        outer = self.state
        kept = len(self.saved)
        inner = self.state = outer.copy()
        matrix = self.get(form.dict.get("Matrix"))
        if type(matrix) is list and len(matrix) == 6:
            numbers = [self.get(value) for value in matrix]
            if all(type(value) in (int, float) for value in numbers):
                inner.ctm = _times(tuple(float(value) for value in numbers), outer.ctm)
        self.draw(content, self.dict_of(form.dict.get("Resources")) or resources, depth + 1)
        del self.saved[kept:]
        self.state = outer
        self.moved = True

    # ---- content --------------------------------------------------------------------------------------------

    def draw(self, content: bytes, resources: dict, depth: int) -> None:
        """Reads the operators of a content stream that place, style and draw text."""
        state = self.state
        kept = len(self.saved)  # the states saved by what draws this content, which its Q does not restore
        unsaved = 0  # the q beyond MAX_SAVED_STATES, each of which a Q answers
        matrix = line = _IDENTITY  # the text matrix and the matrix of the start of the line
        operands: list = []
        marks: list[int] = []  # where in the operands each open array or dictionary starts
        size = len(content)
        match = _TOKEN.match
        pos = 0
        while True:
            found = match(content, pos)
            if found is None:
                return
            kind = found.lastindex
            pos = found.end()
            if kind == 1:
                if marks and len(operands) > marks[-1] and type(operands[-1]) is float:
                    operands[-1] += float(found.group(1))  # in an array, numbers one after another are their sum
                else:
                    operands.append(float(found.group(1)))
            elif kind == 3:
                operands.append(found.group(3))
            elif kind == 2:
                operands.append(_name(found.group(2)))
            elif kind == 4:
                operands.append(_unhex(found.group(4)))
            elif kind == 5:
                mark = found.group(5)
                if mark == b"(":
                    close = _string_end(content, pos, size)
                    operands.append(_unescape(content[pos:close]))
                    pos = close + 1
                elif mark == b"[" or mark == b"<<":
                    if len(marks) < MAX_NESTING:
                        marks.append(len(operands))
                elif mark == b"]" or mark == b">>":
                    if marks:
                        at = marks.pop()
                        if marks:  # an array within an array: no operator read here takes one
                            del operands[at:]
                        else:
                            operands[at:] = [operands[at:]]
                elif mark == b"<":  # a hex string with no end: its digits are taken
                    run = _HEX_RUN.match(content, pos)
                    if run:
                        operands.append(_unhex(run.group()))
                        pos = run.end()
            if kind != 6:
                if len(operands) > MAX_OPERANDS and not marks:
                    del operands[:-64]
                continue
            word = found.group(6)
            if word not in _OPERATORS:
                del operands[:], marks[:]
                continue
            count = len(operands)
            last = operands[-1] if count else None
            if word == b"Tj":
                if type(last) is bytes:
                    matrix = self.show(last, matrix)
            elif word == b"TJ":
                if type(last) is list:
                    matrix = self.show_all(last, matrix)
            elif word == b"Td" or word == b"TD":
                if count >= 2 and type(last) is float and type(operands[-2]) is float:
                    if word == b"TD":
                        state.leading = -last
                    matrix = line = _moved(line, operands[-2], last)
                    self.moved = True
            elif word == b"Tm":
                six = _six(operands)
                if six is not None:
                    matrix = line = six
                    self.moved = True
            elif word == b"T*":
                matrix = line = _moved(line, 0.0, -state.leading)
                self.moved = True
            elif word == b"'" or word == b'"':
                if word == b'"' and count >= 3 and type(operands[-3]) is float and type(operands[-2]) is float:
                    state.word, state.spacing = operands[-3], operands[-2]
                matrix = line = _moved(line, 0.0, -state.leading)
                self.moved = True
                if type(last) is bytes:
                    matrix = self.show(last, matrix)
            elif word == b"Tf":
                if count >= 2 and type(last) is float and type(operands[-2]) is str:
                    state.font = self.font_of(self.dict_of(resources.get("Font")).get(operands[-2]))
                    state.size = last
            elif word == b"BT":
                matrix = line = _IDENTITY
                self.moved = True
            elif word == b"q":
                if len(self.saved) < MAX_SAVED_STATES:
                    self.saved.append(state.copy())
                else:
                    unsaved += 1
            elif word == b"Q":
                if unsaved:
                    unsaved -= 1
                elif len(self.saved) > kept:
                    state = self.state = self.saved.pop()
                    self.moved = True
            elif word == b"cm":
                six = _six(operands)
                if six is not None:
                    state.ctm = _times(six, state.ctm)
                    self.moved = True
            elif word == b"Tr":
                if type(last) is float and 0 <= last <= 7:
                    state.mode = int(last)
            elif word == b"Tc" or word == b"Tw" or word == b"Tz" or word == b"TL":
                if type(last) is float:
                    if word == b"Tc":
                        state.spacing = last
                    elif word == b"Tw":
                        state.word = last
                    elif word == b"Tz":
                        state.scale = last / 100
                    else:
                        state.leading = last
            elif word == b"g" or word == b"rg" or word == b"k":
                state.fill_space = 1 if word == b"g" else 3 if word == b"rg" else 4
                state.fill_white = _white(state.fill_space, operands)
            elif word == b"G" or word == b"RG" or word == b"K":
                state.stroke_space = 1 if word == b"G" else 3 if word == b"RG" else 4
                state.stroke_white = _white(state.stroke_space, operands)
            elif word == b"cs" or word == b"CS":
                kind_of = self.space(resources, last) if type(last) is str else 0
                if word == b"cs":
                    state.fill_space, state.fill_white = kind_of, False
                else:
                    state.stroke_space, state.stroke_white = kind_of, False
            elif word == b"sc" or word == b"scn":
                state.fill_white = _white(state.fill_space, operands)
            elif word == b"SC" or word == b"SCN":
                state.stroke_white = _white(state.stroke_space, operands)
            elif word == b"gs":
                if type(last) is str:
                    self.extra_state(state, self.dict_of(self.dict_of(resources.get("ExtGState")).get(last)))
            elif word == b"Do":
                if type(last) is str and depth < MAX_FORM_DEPTH:
                    form = self.get(self.dict_of(resources.get("XObject")).get(last))
                    if type(form) is _Stream and form.dict.get("Subtype") == "Form":
                        self.form(form, resources, depth)
            elif word == b"ID":  # the bytes of an image written within the content: passed over to their end
                ends = _INLINE_IMAGE_END.search(content, pos)
                pos = ends.end() if ends else size
            del operands[:], marks[:]

    def extra_state(self, state: _State, extra: dict) -> None:
        """What `gs` sets of the state: the opacity of the fill and of the stroke, and a font."""
        fill, stroke = self.get(extra.get("ca")), self.get(extra.get("CA"))
        if type(fill) in (int, float):
            state.fill_clear = fill <= 1 - WHITE
        if type(stroke) in (int, float):
            state.stroke_clear = stroke <= 1 - WHITE
        font = self.get(extra.get("Font"))
        if type(font) is list and len(font) == 2:
            made = self.font_of(font[0])
            size = self.get(font[1])
            if made is not None and type(size) in (int, float):
                state.font, state.size = made, float(size)

    def show(self, raw: bytes, matrix: tuple) -> tuple:
        """Tj: takes a string drawn at the text matrix `matrix` into one of the two texts, and gives the
        matrix after it."""
        state = self.state
        text, width, count, spaces, missed = (state.font or self.plain).read(raw)
        if missed:
            self.result.undecoded += 1
        return self.place(text, (width * state.size + count * state.spacing + spaces * state.word) * state.scale,
                          matrix)

    def show_all(self, items: list, matrix: tuple) -> tuple:
        """TJ: strings and, between them, moves to the left in thousandths of the font size. Strings with
        only a small move between them are taken as one run; a move that put() reads as a gap ends the run."""
        state = self.state
        read = (state.font or self.plain).read
        size, spacing, word, scale = state.size, state.spacing, state.word, state.scale
        near, far = WORD_GAP * abs(size), -LINE_GAP * abs(size)
        texts: list[str] = []
        advance = move = 0.0  # of the run so far, and of the numbers since its last string
        for item in items:
            kind = type(item)
            if kind is float:
                move -= item / 1000 * size * scale
            elif kind is bytes:
                if texts and far <= move <= near:
                    advance += move
                else:
                    if texts:
                        matrix = self.place("".join(texts), advance, matrix)
                        texts, advance = [], 0.0
                    matrix = _moved(matrix, move, 0.0)
                move = 0.0
                text, width, count, spaces, missed = read(item)
                if missed:
                    self.result.undecoded += 1
                texts.append(text)
                advance += (width * size + count * spacing + spaces * word) * scale
        if texts:
            matrix = self.place("".join(texts), advance, matrix)
        return _moved(matrix, move, 0.0) if move else matrix

    def place(self, text: str, advance: float, matrix: tuple) -> tuple:
        """Takes text drawn at the text matrix `matrix`, which moves the pen `advance` along the line, into
        the text a reader sees or the one a reader does not, and gives the matrix after it."""
        state = self.state
        a, b, c, d, e, f = matrix
        if text:
            g, h, i, j, k, m = state.ctm
            along_x, along_y = a * g + b * i, a * h + b * j  # one unit along the line of text, on the page
            up_x, up_y = c * g + d * i, c * h + d * j  # one unit up from it
            x, y = e * g + f * i + k, e * h + f * j + m  # where the text starts on the page
            mode = state.mode
            no_fill = state.fill_white or state.fill_clear
            no_stroke = state.stroke_white or state.stroke_clear
            if mode == 3 or mode == 7 or abs(state.size) < TINY_FONT:
                target = self.unseen
            elif mode == 0 or mode == 4:
                target = self.unseen if no_fill else self.shown
            elif mode == 1 or mode == 5:
                target = self.unseen if no_stroke else self.shown
            else:
                target = self.unseen if no_fill and no_stroke else self.shown
            exact = state.font is not None and state.font.exact
            self.put(target, text, x, y, along_x, along_y, math.hypot(up_x, up_y), abs(state.size), exact)
            target.x, target.y = x + advance * along_x, y + advance * along_y
            self.moved = False
        return (a, b, c, d, e + advance * a, f + advance * b)

    def put(self, target: _Text, text: str, x: float, y: float, along_x: float, along_y: float, up: float,
            size: float, exact: bool) -> None:
        """Adds a run to a text, after a space or a newline when it is drawn apart from the run before it."""
        gap = ""
        if target.begun:
            unit = math.hypot(along_x, along_y)
            if target.fresh:
                gap = "\n"
            elif not unit > 0:
                gap = " "
            else:
                from_x, from_y = x - target.x, y - target.y
                along = (from_x * along_x + from_y * along_y) / unit
                across = abs(from_x * along_y - from_y * along_x) / unit
                if across > LINE_GAP * size * (up or unit):
                    gap = "\n"
                elif along > WORD_GAP * size * unit or along < -LINE_GAP * size * unit:
                    gap = " "
                elif self.moved and not exact:  # placed anew in a font whose widths are a guess
                    gap = " "
            if target.blank or text[0].isspace():
                gap = "" if gap == " " or target.ended else gap
        target.fresh = False
        piece = gap + text
        if len(piece) > self.chars_left:
            if self.chars_left:
                target.add(piece[:self.chars_left])
            self.chars_left = 0
            self.note(f"draws more than {self.max_chars} characters of text, so only the first {self.max_chars} "
                      "were read")
            raise _Stop
        self.chars_left -= len(piece)
        target.add(piece)

    # ---- the whole file -------------------------------------------------------------------------------------

    def run(self) -> None:
        try:
            self.scan()
        except _Full:
            self.note(f"holds more than {MAX_OBJECT_ITEMS} values in its objects, so the objects after them "
                      "were not read")
        if any(trailer.get("Encrypt") is not None for trailer in self.trailers):
            self.result.not_read = "is encrypted, so its text was not read"
            return
        if not self.objects:
            self.note("holds no object that this reader could find, so no text was read")
            return
        try:
            self.object_streams()
        except _Full:
            self.note(f"holds more than {MAX_OBJECT_ITEMS} values in its objects, so the objects after them "
                      "were not read")
        if not self.pages():
            self.every_stream()

    def finish(self) -> PdfText:
        self.result.shown = self.shown.whole()
        self.result.unseen = self.unseen.whole()
        return self.result


def read(data: bytes, *, max_streams: int = 2_000, max_stream_bytes: int = 4 * 1024 * 1024,
         max_unpacked_bytes: int = 32 * 1024 * 1024, max_chars: int = 2_000_000) -> PdfText:
    """The text the PDF in `data` draws: what a reader sees of it in `shown`, what a reader does not in
    `unseen`. Never raises for what the file holds; `not_read` says what was not read, and why."""
    reader = _Reader(b"", max_streams, max_stream_bytes, max_unpacked_bytes, max_chars)
    try:
        reader.data = data if type(data) is bytes else bytes(data)
        reader.run()
    except _Stop:
        pass
    except Exception as problem:  # noqa: BLE001  (whatever a hostile file brings about, the caller goes on)
        reader.note(f"could not be read to its end ({type(problem).__name__}), so only a part of its text was read")
    return reader.finish()
