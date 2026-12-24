"""pdf_text.py: the text a PDF draws, and which of it a reader does not see.

No PDF library is installed, so every file here is written by the helpers below: objects, streams (plain or
packed) and a trailer, with no cross-reference table, which the reader does not use.
"""

import base64
import binascii
import random
import time
import tracemalloc
import unittest
import zlib

import support
from agent_sentinel import pdf_text

FONT = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
FAILED = "could not be read to its end"  # how `not_read` starts when the reader itself failed on a file


def stream(content, entries=b"", length=None):
    """The body of a stream object that holds `content` as it is; `length` is the /Length it states."""
    stated = len(content) if length is None else length
    return b"<< /Length %d %s >>\nstream\n%s\nendstream" % (stated, entries, content)


def packed(content, entries=b""):
    """The body of a stream object that holds `content` packed with Flate."""
    return stream(zlib.compress(content), b"/Filter /FlateDecode " + entries)


def pdf(objects, trailer=b"<< /Root 1 0 R >>"):
    """A file of these objects (number -> body) and a trailer."""
    parts = [b"%PDF-1.7\n"]
    parts += [b"%d 0 obj\n%s\nendobj\n" % (number, body) for number, body in objects.items()]
    if trailer:
        parts.append(b"trailer\n" + trailer + b"\n")
    parts.append(b"%%EOF\n")
    return b"".join(parts)


def one_page(content, fonts=None, more=None, resources=b""):
    """A file of one page that draws `content`: the body of a stream object, or the operators themselves.
    `fonts` are the bodies of the page's fonts by name (objects 10 and on), `more` are further objects by
    number, and `resources` are further entries of the page's resources."""
    fonts = {"F1": FONT} if fonts is None else fonts
    names = b" ".join(b"/%s %d 0 R" % (name.encode(), 10 + at) for at, name in enumerate(fonts))
    objects = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3: b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << %s >> %s >> >>" % (names, resources),
        4: content if content.lstrip().startswith(b"<<") else stream(content),
    }
    objects.update((10 + at, body) for at, body in enumerate(fonts.values()))
    objects.update(more or {})
    return pdf(objects)


def pages(contents, trailer=b"<< /Root 1 0 R >>"):
    """A file of one page for each of `contents`, all with the font F1 from the page tree's own resources."""
    kids = b" ".join(b"%d 0 R" % (10 + 2 * at) for at in range(len(contents)))
    objects = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        2: b"<< /Type /Pages /Kids [%s] /Count %d /Resources << /Font << /F1 3 0 R >> >> >>" % (kids, len(contents)),
        3: FONT,
    }
    for at, content in enumerate(contents):
        objects[10 + 2 * at] = b"<< /Type /Page /Parent 2 0 R /Contents %d 0 R >>" % (11 + 2 * at)
        objects[11 + 2 * at] = content if content.lstrip().startswith(b"<<") else stream(content)
    return pdf(objects, trailer)


def read(content, **given):
    """What the reader finds in a file of one page that draws `content`."""
    return pdf_text.read(one_page(content, **given))


def lzw(data):
    """`data` packed as LZWDecode reads it: a clear code, codes of 9 to 12 bits, the end code. The width of a
    code follows the size of the table the one who unpacks has by then, one code early."""
    codes = []
    sent = 0  # codes since the last clear code
    table = {}

    def width():
        size = 259 + max(sent - 1, 0)
        return 12 if size >= 2048 else 11 if size >= 1024 else 10 if size >= 512 else 9

    def clear():
        nonlocal sent, table
        codes.append((256, width()))
        table = {bytes([code]): code for code in range(256)}
        sent = 0

    clear()
    run = b""
    for byte in data:
        longer = run + bytes([byte])
        if longer in table:
            run = longer
            continue
        codes.append((table[run], width()))
        sent += 1
        table[longer] = 257 + sent
        run = bytes([byte])
        if 257 + sent >= 4093:
            clear()
    if run:
        codes.append((table[run], width()))
        sent += 1
    codes.append((257, width()))
    value = bits = 0
    for code, size in codes:
        value = (value << size) | code
        bits += size
    return (value << (-bits % 8)).to_bytes((bits + 7) // 8, "big")


def run_lengths(data):
    """`data` packed as RunLengthDecode reads it: runs of one byte where there are, the rest as it is."""
    out = bytearray()
    at = 0
    while at < len(data):
        same = 1
        while at + same < len(data) and data[at + same] == data[at] and same < 128:
            same += 1
        if same > 1:
            out += bytes([257 - same, data[at]])
        else:
            out += bytes([0, data[at]])
        at += same
    return bytes(out) + b"\x80"


def png_rows(data, columns):
    """`data` as the PNG predictor "Up" writes it: rows of `columns` bytes, each less the row above it."""
    data += b" " * (-len(data) % columns)
    above = bytes(columns)
    out = bytearray()
    for at in range(0, len(data), columns):
        row = data[at:at + columns]
        out += b"\x02" + bytes((byte - over) & 0xFF for byte, over in zip(row, above))
        above = row
    return bytes(out)


def tiff_rows(data, columns):
    """`data` as the TIFF predictor writes it: in rows of `columns` bytes, each byte less the one before."""
    data += b" " * (-len(data) % columns)
    out = bytearray()
    for at in range(0, len(data), columns):
        row = data[at:at + columns]
        out += row[:1] + bytes((row[i] - row[i - 1]) & 0xFF for i in range(1, columns))
    return bytes(out)


def unicode_map(body, spans=b"<00> <FF>"):
    """The body of a /ToUnicode stream object with these bfchar and bfrange sections."""
    return stream(b"/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n"
                  b"/CMapName /Adobe-Identity-UCS def /CMapType 2 def\n"
                  b"1 begincodespacerange " + spans + b" endcodespacerange\n" + body +
                  b"\nendcmap CMapName currentdict /CMap defineresource pop end end")


WORDS = b"BT /F1 12 Tf 72 700 Td (Hello) Tj ( world) Tj ET"
TWO_BYTE_MAP = unicode_map(
    b"3 beginbfchar <0001> <0048> <0002> <0069> <0003> <0020> endbfchar\n"
    b"2 beginbfrange <0010> <0012> <0061> <0020> <0021> [<03A9> <00660066>] endbfrange", b"<0000> <FFFF>")
COMPOSITE = (b"<< /Type /Font /Subtype /Type0 /BaseFont /Made /Encoding /Identity-H /DescendantFonts [31 0 R] "
             b"/ToUnicode 30 0 R >>")
DESCENDANT = (b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /Made /DW 1000 /W [1 [500 500 250] 16 18 500] "
              b"/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> >>")


def composite_page(content):
    """A file of one page whose font F1 is a composite font with a /ToUnicode map and widths."""
    return one_page(content, fonts={"F1": COMPOSITE}, more={30: TWO_BYTE_MAP, 31: DESCENDANT})


def object_stream_file(content=b"BT /F1 12 Tf 72 700 Td (kept in an object stream) Tj ET"):
    """A file whose catalogue, page tree, page and font are kept in an object stream; only the two streams
    are objects of the file itself."""
    kept = {1: b"<< /Type /Catalog /Pages 2 0 R >>", 2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            3: b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>", 5: FONT}
    index, bodies = b"", b""
    for number, body in kept.items():
        index += b"%d %d " % (number, len(bodies))
        bodies += body + b"\n"
    held = zlib.compress(index + bodies)
    return pdf({4: stream(content),
                6: stream(held, b"/Type /ObjStm /N %d /First %d /Filter /FlateDecode" % (len(kept), len(index)))},
               b"<< /Root 1 0 R >>")


def form_file():
    """A page with the font F1 from its /Pages parent, which draws a form that has a font F1 of its own with
    another encoding: the same code is another letter in the form."""
    other = (b"<< /Type /Font /Subtype /Type1 /BaseFont /Other "
             b"/Encoding << /Type /Encoding /Differences [65 /Omega /B] >> >>")
    form = stream(b"BT /F1 12 Tf 0 0 Td (A in the form) Tj ET",
                  b"/Type /XObject /Subtype /Form /BBox [0 0 200 50] /Matrix [1 0 0 1 72 500] "
                  b"/Resources << /Font << /F1 7 0 R >> >>")
    return pdf({
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        2: b"<< /Type /Pages /Kids [8 0 R] /Count 1 /Resources << /Font << /F1 5 0 R >> >> >>",
        8: b"<< /Type /Pages /Parent 2 0 R /Kids [3 0 R] /Count 1 >>",
        3: b"<< /Type /Page /Parent 8 0 R /Contents 4 0 R /Resources << /XObject << /Fm1 6 0 R >> >> >>",
        4: stream(b"BT /F1 12 Tf 72 700 Td (A on the page) Tj ET q /Fm1 Do Q BT /F1 12 Tf 72 300 Td (A after) Tj ET"),
        5: FONT, 6: form, 7: other})


UNSEEN = (b"BT /F1 12 Tf 72 700 Td (seen one) Tj ET\n"
          b"BT /F1 12 Tf 3 Tr 72 680 Td (mode three) Tj ET\n"
          b"BT /F1 12 Tf 0 Tr 1 1 1 rg 72 660 Td (white) Tj ET\n"
          b"BT /F1 0.4 Tf 0 g 72 640 Td (tiny) Tj ET\n"
          b"BT /F1 12 Tf 72 620 Td (seen two) Tj ET")


def fixtures():
    """Files that between them use everything the reader reads: for the tests that cut and change them."""
    cmap = unicode_map(b"2 beginbfchar <01> <0048> <02> <0069> endbfchar\n1 beginbfrange <10> <12> <0061> endbfrange")
    mapped = b"<< /Type /Font /Subtype /TrueType /BaseFont /Made /FirstChar 1 /Widths [500 500] /ToUnicode 30 0 R >>"
    differences = (b"<< /Type /Font /Subtype /Type1 /BaseFont /Made /Encoding << /BaseEncoding /WinAnsiEncoding "
                   b"/Differences [1 /H /e /l /o 39 /quotesingle /uni20AC /g99] >> >>")
    content = b"BT /F1 12 Tf 72 700 Td (packed in a chain) Tj ET"
    return {
        "words": one_page(WORDS),
        "lines": one_page(b"BT /F1 12 Tf 14 TL 72 700 Td (one) Tj T* (two) Tj (three) ' 1 2 (four) \" ET"),
        "strings": one_page(b"BT /F1 12 Tf (a\\(b\\)c \\101\\102 (nested (twice)) \\\\) Tj <48 65 78> Tj ET"),
        "packed": one_page(packed(WORDS)),
        "chain": one_page(stream(base64.a85encode(zlib.compress(content)) + b"~>",
                                 b"/Filter [/ASCII85Decode /FlateDecode]")),
        "hex": one_page(stream(binascii.hexlify(content) + b">", b"/Filter /ASCIIHexDecode")),
        "lzw": one_page(stream(lzw(content * 40), b"/Filter /LZWDecode")),
        "runs": one_page(stream(run_lengths(content), b"/Filter /RunLengthDecode")),
        "predictor": one_page(stream(zlib.compress(png_rows(content, 8)),
                                     b"/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 8 >>")),
        "object stream": object_stream_file(),
        "map": one_page(b"BT /F1 12 Tf <0102> Tj <101112> Tj ET", fonts={"F1": mapped}, more={30: cmap}),
        "composite": composite_page(b"BT /F1 10 Tf 72 700 Td <00010002> Tj 10 0 Td <0010> Tj 5 0 Td <0011> Tj ET"),
        "differences": one_page(b"BT /F1 12 Tf <0102030304> Tj (') Tj ET", fonts={"F1": differences}),
        "form": form_file(),
        "unseen": one_page(UNSEEN),
        "colours": one_page(b"/Cs1 cs 1 1 1 sc /GS1 gs BT /F1 12 Tf (a) Tj ET q 0 0 0 0 k 2 Tr 1 G BT (b) Tj ET Q",
                            resources=b"/ColorSpace << /Cs1 [/ICCBased 40 0 R] >> /ExtGState << /GS1 41 0 R >>",
                            more={40: stream(b"profile", b"/N 3"), 41: b"<< /Type /ExtGState /ca 0 /CA 1 >>"}),
        "encrypted": pdf({1: b"<< /Type /Catalog /Pages 2 0 R >>", 9: b"<< /Filter /Standard /V 1 /R 2 >>"},
                         b"<< /Root 1 0 R /Encrypt 9 0 R >>"),
        "wrong length": one_page(stream(WORDS, length=7)),
        "no tree": pdf({4: stream(WORDS), 5: b"<< /Font << /F1 6 0 R >> >>", 6: FONT}, b""),
        "pages": pages([b"BT /F1 12 Tf (first page) Tj ET", packed(b"BT /F1 12 Tf (second page) Tj ET")]),
    }


class TextOfAPage(unittest.TestCase):
    def test_text_drawn_with_tj_is_shown_in_the_order_it_is_drawn(self):
        found = read(WORDS)
        self.assertEqual(found.shown, "Hello world")
        self.assertEqual((found.unseen, found.streams, found.undecoded, found.not_read), ("", 1, 0, None))

    def test_the_strings_of_a_tj_array_are_joined_and_a_large_gap_in_it_is_a_space(self):
        found = read(b"BT /F1 12 Tf 72 700 Td [(Sec)-20(ond)-300(line) 40 (s)-171(x)-169(y)] TJ ET")
        self.assertEqual(found.shown, "Second lines xy")

    def test_the_numbers_between_two_strings_of_a_tj_array_count_together(self):
        found = read(b"BT /F1 12 Tf 72 700 Td "
                     b"[(a) -100 -100 (b) -300 200 (c) 400 -600 (d) [(no) [(text)]] 9 (e)] TJ ET")
        self.assertEqual(found.shown, "a bc de")

    def test_a_tj_array_of_any_length_is_read(self):
        letters = b"".join(b"(%c) %d " % (97 + at % 26, 5 if at % 7 else -400) for at in range(150_000))
        found = read(b"BT /F1 12 Tf 72 700 Td [" + letters + b"] TJ (end) Tj ET")
        wanted = "".join(chr(97 + at % 26) + ("" if at % 7 else " ") for at in range(150_000)) + "end"
        self.assertEqual(found.shown, wanted)

    def test_a_move_to_a_new_line_is_a_newline(self):
        found = read(b"BT /F1 12 Tf 14 TL 72 700 Td (one) Tj 0 -14 Td (two) Tj T* (three) Tj (four) ' "
                     b"1 2 (five) \" 0 -14 TD (six) Tj T* (seven) Tj 1 0 0 1 72 400 Tm (eight) Tj ET")
        self.assertEqual(found.shown, "one\ntwo\nthree\nfour\nfive\nsix\nseven\neight")

    def test_text_objects_on_one_line_are_one_line_and_on_two_lines_are_two(self):
        found = read(b"BT /F1 10 Tf 72 700 Td (left) Tj ET BT /F1 10 Tf 300 700 Td (right) Tj ET "
                     b"BT /F1 10 Tf 72 680 Td (below) Tj ET")
        self.assertEqual(found.shown, "left right\nbelow")

    def test_text_placed_letter_by_letter_is_joined_when_the_font_gives_its_widths(self):
        # Each code of the font is 0.5 wide, so at size 10 the next letter belongs 5 further on: placed there
        # it is the same word, placed 8 further on it is the next word.
        found = pdf_text.read(composite_page(
            b"BT /F1 10 Tf 72 700 Td <0010> Tj 5 0 Td <0011> Tj 5 0 Td <0012> Tj 8 0 Td <0010> Tj ET "
            b"BT /F1 10 Tf 95 700 Td <0011> Tj ET BT /F1 10 Tf 110 700 Td <0012> Tj ET"))
        self.assertEqual(found.shown, "abc ab c")

    def test_text_placed_anew_in_a_font_without_widths_gets_a_space(self):
        found = read(b"BT /F1 10 Tf 72 700 Td (a) Tj 5 0 Td (b) Tj ET")
        self.assertEqual(found.shown, "a b")

    def test_the_page_matrix_and_the_text_matrix_say_where_a_run_is(self):
        # The second run is on the same line of the page as the first, by another matrix.
        found = read(b"BT /F1 10 Tf 1 0 0 1 72 700 Tm (same) Tj ET "
                     b"q 2 0 0 2 0 0 cm BT /F1 5 Tf 100 350 Td (line) Tj ET Q "
                     b"q 1 0 0 1 0 -40 cm BT /F1 10 Tf 72 700 Td (lower) Tj ET Q")
        self.assertEqual(found.shown, "same line\nlower")

    def test_each_page_starts_on_a_new_line_and_the_pages_come_in_their_order(self):
        found = pdf_text.read(pages([b"BT /F1 12 Tf 72 700 Td (first page) Tj ET",
                                     packed(b"BT /F1 12 Tf 72 700 Td (second page) Tj ET"),
                                     b"BT /F1 12 Tf 72 700 Td (third page) Tj ET"]))
        self.assertEqual(found.shown, "first page\nsecond page\nthird page")
        self.assertEqual(found.streams, 3)

    def test_a_page_with_several_content_streams_is_read_as_one(self):
        file = pdf({1: b"<< /Type /Catalog /Pages 2 0 R >>", 2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                    3: b"<< /Type /Page /Parent 2 0 R /Contents [4 0 R 5 0 R] /Resources << /Font << /F1 6 0 R >> >> "
                       b">>",
                    4: stream(b"BT /F1 12 Tf 3 Tr 72 700 Td (begun) Tj"), 5: packed(b"( and ended) Tj ET"), 6: FONT})
        found = pdf_text.read(file)
        self.assertEqual((found.shown, found.unseen, found.streams), ("", "begun and ended", 2))

    def test_escapes_octal_codes_and_nested_parentheses_are_read(self):
        found = read(b"BT /F1 12 Tf (a\\(b\\)c \\101\\102\\7x (nested (twice)) \\\\ \\q) Tj "
                     b"(line\\\nfolded\\nnext \\0612) Tj ET")
        self.assertEqual(found.shown, "a(b)c ABx (nested (twice)) \\ qlinefolded next 12")
        self.assertEqual(found.undecoded, 1)  # the string with the code 7, which is no character

    def test_hex_strings_are_read(self):
        found = read(b"BT /F1 12 Tf <48656C6c6f> Tj <20 77 6F\n72 6C 64> Tj <2> Tj [<41> -100 <42>] TJ <43 Tj ET")
        self.assertEqual(found.shown, "Hello world ABC")

    def test_comments_inline_images_and_marked_content_are_passed_over(self):
        found = read(b"% (not text) Tj\nBT /F1 12 Tf (before) Tj ET\n"
                     b"BI /W 2 /H 2 /BPC 8 /CS /G ID (\x00(Tj\xff EI\n"
                     b"/Span << /ActualText (other) /MCID 0 >> BDC BT /F1 12 Tf 72 600 Td (after) Tj ET EMC")
        self.assertEqual(found.shown, "before\nafter")

    def test_text_drawn_with_no_font_named_in_the_resources_is_read_as_latin_1(self):
        found = read(b"BT /Missing 12 Tf (caf\xe9) Tj ET")
        self.assertEqual(found.shown, "caf\u00e9")


class Streams(unittest.TestCase):
    CONTENT = b"BT /F1 12 Tf 72 700 Td (text in a packed stream) Tj ET"

    def shown(self, body):
        found = pdf_text.read(one_page(body))
        self.assertIsNone(found.not_read)
        return found.shown

    def test_a_stream_packed_with_flate_is_read(self):
        self.assertEqual(self.shown(packed(self.CONTENT)), "text in a packed stream")
        self.assertEqual(self.shown(stream(zlib.compress(self.CONTENT), b"/Filter [/Fl]")), "text in a packed stream")

    def test_a_stream_in_hex_is_read(self):
        body = binascii.hexlify(self.CONTENT)
        spaced = b"\n".join(body[at:at + 40] for at in range(0, len(body), 40)) + b">"
        self.assertEqual(self.shown(stream(spaced, b"/Filter /ASCIIHexDecode")), "text in a packed stream")

    def test_a_stream_in_base_85_is_read(self):
        content = self.CONTENT + bytes(8) + b" BT 72 680 Td (after zeros) Tj ET"  # eight zero bytes are "zz"
        body = base64.a85encode(content)
        self.assertIn(b"z", body)
        self.assertEqual(self.shown(stream(body + b"~>", b"/Filter /ASCII85Decode")),
                         "text in a packed stream\nafter zeros")
        self.assertEqual(self.shown(stream(b"<~" + base64.a85encode(self.CONTENT, wrapcol=30) + b"~>",
                                           b"/Filter /A85")), "text in a packed stream")

    def test_a_stream_packed_with_lzw_is_read(self):
        # The example of the format's description: "-----A---B" is these nine bytes.
        self.assertEqual(pdf_text._unlzw(bytes.fromhex("800B6050220C0C8501"), 100, {}), (b"-----A---B", False))
        self.assertEqual(self.shown(stream(lzw(self.CONTENT), b"/Filter /LZWDecode")), "text in a packed stream")
        # Enough text that the codes grow to 12 bits and the table is cleared and begun again.
        rng = random.Random(7)
        words = b" ".join(bytes(rng.choice(b"abcdefghij") for _ in range(rng.randint(1, 9))) for _ in range(4000))
        long = b"BT /F1 12 Tf (" + words + b") Tj ET"
        self.assertEqual(pdf_text._unlzw(lzw(long), len(long), {}), (long, False))
        self.assertEqual(self.shown(stream(lzw(long), b"/Filter /LZWDecode")), words.decode())

    def test_a_stream_packed_in_run_lengths_is_read(self):
        content = self.CONTENT + b" " * 300 + b"BT 72 680 Td (after the run) Tj ET"
        self.assertEqual(self.shown(stream(run_lengths(content), b"/Filter /RunLengthDecode")),
                         "text in a packed stream\nafter the run")

    def test_a_chain_of_filters_is_undone_in_its_order(self):
        body = base64.a85encode(zlib.compress(lzw(self.CONTENT))) + b"~>"
        self.assertEqual(self.shown(stream(body, b"/Filter [/ASCII85Decode /FlateDecode /LZWDecode]")),
                         "text in a packed stream")
        body = binascii.hexlify(run_lengths(self.CONTENT)) + b">"
        self.assertEqual(self.shown(stream(body, b"/Filter [/AHx /RL] /DecodeParms [null null]")),
                         "text in a packed stream")

    def test_the_png_and_tiff_predictors_are_undone(self):
        rows = zlib.compress(png_rows(self.CONTENT, 8))
        self.assertEqual(self.shown(stream(rows, b"/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 8 >>")),
                         "text in a packed stream")
        rows = zlib.compress(tiff_rows(self.CONTENT, 16))
        entries = b"/Filter [/FlateDecode] /DecodeParms [<< /Predictor 2 /Columns 16 >>]"
        self.assertEqual(self.shown(stream(rows, entries)), "text in a packed stream")
        # Every way a PNG row can be made: none, left, up, average and Paeth.
        plain = bytes(range(40, 72))
        row_kinds = {0: plain[:8], 1: bytes((plain[8 + i] - (plain[7 + i] if i else 0)) & 0xFF for i in range(8)),
                     2: bytes((plain[16 + i] - plain[8 + i]) & 0xFF for i in range(8))}
        row_kinds[3] = bytes((plain[24 + i] - (((plain[23 + i] if i else 0) + plain[16 + i]) >> 1)) & 0xFF
                             for i in range(8))
        made = b"".join(bytes([kind]) + row for kind, row in row_kinds.items())
        self.assertEqual(pdf_text._unpredict(made, {"Predictor": 15, "Columns": 8}), plain)
        self.assertEqual(pdf_text._unpredict(b"\x04" + bytes([40, 1, 1, 1]), {"Predictor": 15, "Columns": 4}),
                         bytes([40, 41, 42, 43]))

    def test_a_stream_packed_in_a_way_that_is_not_undone_is_not_read_and_said(self):
        for entries in (b"/Filter /DCTDecode", b"/Filter [/FlateDecode /Crypt]", b"/Filter [(Fl)]",
                        b"/Filter /FlateDecode /DecodeParms << /Predictor 99 >>",
                        b"/Filter [/Fl /Fl /Fl /Fl /Fl /Fl /Fl /Fl /Fl]"):
            with self.subTest(entries=entries):
                found = pdf_text.read(one_page(stream(zlib.compress(self.CONTENT), entries)))
                self.assertEqual((found.shown, found.streams), ("", 0))
                self.assertIn("whose packing this reader does not undo", found.not_read)
        found = pdf_text.read(one_page(stream(self.CONTENT, b"/Filter [/Fl /Fl /Fl /Fl /Fl /Fl /Fl /Fl /Fl]")))
        self.assertIn("(more than 8 filters)", found.not_read)
        found = pdf_text.read(one_page(stream(self.CONTENT, b"/Filter /Fl /DecodeParms << /Predictor 3 >>")))
        self.assertIn("(/Fl, with a predictor)", found.not_read)
        found = pdf_text.read(one_page(stream(self.CONTENT, b"/Filter /J#42IG2Decode")))
        self.assertTrue(found.not_read.startswith("holds a stream whose packing this reader does not undo "
                                                  "(/JBIG2Decode), so"))
        found = pdf_text.read(one_page(stream(self.CONTENT, b"/Filter /A#0a#28b#29\xff")))
        self.assertIn("(/A??b??)", found.not_read)

    def test_a_packed_stream_that_is_cut_short_is_read_up_to_the_cut(self):
        long = b"BT /F1 12 Tf 72 700 Td (the start of it) Tj ET " + bytes(range(33, 127)) * 40
        body = zlib.compress(long)
        found = pdf_text.read(one_page(stream(body[:len(body) // 2], b"/Filter /FlateDecode")))
        self.assertTrue(found.shown.startswith("the start of it"))

    def test_a_wrong_length_or_none_is_passed_over_and_a_length_in_another_object_is_used(self):
        for name, body, more in (
                ("too short", stream(self.CONTENT, length=5), None),
                ("too long", stream(self.CONTENT, length=5000), None),
                ("far too long", stream(self.CONTENT, length=10 ** 14), None),
                ("not a number", b"<< /Length /Many >>\nstream\n" + self.CONTENT + b"\nendstream", None),
                ("none", b"<< >>\r\nstream\r\n" + self.CONTENT + b"\r\nendstream", None),
                ("in another object", b"<< /Length 30 0 R >>\nstream\n" + self.CONTENT + b"\nendstream",
                 {30: b"%d" % len(self.CONTENT)}),
                ("a wrong one in another object", b"<< /Length 30 0 R >> stream\n" + self.CONTENT + b"\nendstream",
                 {30: b"3"}),
                ("a reference to nothing", b"<< /Length 99 0 R >>\nstream\n" + self.CONTENT + b"\nendstream", None)):
            with self.subTest(name):
                found = pdf_text.read(one_page(body, more=more))
                self.assertEqual((found.shown, found.not_read), ("text in a packed stream", None))

    def test_a_length_in_another_object_ends_a_stream_that_holds_the_word_endstream(self):
        content = b"BT /F1 12 Tf (before) Tj ( endstream ) Tj (after) Tj ET"
        body = b"<< /Length 30 0 R >>\nstream\n" + content + b"\nendstream"
        found = pdf_text.read(one_page(body, more={30: b"%d" % len(content)}))
        self.assertEqual(found.shown, "before endstream after")

    def test_objects_kept_in_an_object_stream_are_read(self):
        found = pdf_text.read(object_stream_file())
        self.assertEqual((found.shown, found.streams, found.not_read), ("kept in an object stream", 1, None))

    def test_of_two_objects_with_one_number_the_later_one_stands(self):
        file = one_page(b"BT /F1 12 Tf (the old page) Tj ET")
        file = file.replace(b"%%EOF\n", b"4 0 obj\n" + stream(b"BT /F1 12 Tf (the new page) Tj ET") +
                            b"\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n")
        self.assertEqual(pdf_text.read(file).shown, "the new page")
        # An object written after an object stream stands over the one the stream keeps under its number.
        later = object_stream_file() + b"5 0 obj\n<< /Type /Font /Subtype /Type1 /Encoding << /Differences " \
                                       b"[107 /K] >> >>\nendobj\n"
        self.assertEqual(pdf_text.read(later).shown, "Kept in an object stream")

    def test_a_cross_reference_table_that_lies_changes_nothing(self):
        file = one_page(WORDS).replace(b"trailer", b"xref\n0 3\n0000000000 65535 f \n0000000001 00000 n \n"
                                                    b"9999999999 00000 n \ntrailer")
        self.assertEqual(pdf_text.read(file + b"startxref\n123456789\n%%EOF\n").shown, "Hello world")


class Fonts(unittest.TestCase):
    def test_a_tounicode_map_gives_the_characters_of_one_byte_codes(self):
        cmap = unicode_map(b"3 beginbfchar <01> <0048> <02> <0069> <03> <D83DDE00> endbfchar\n"
                           b"2 beginbfrange <10> <12> <0061> <20> <22> [<0058> <00590059> <03A9>] endbfrange")
        font = b"<< /Type /Font /Subtype /TrueType /BaseFont /Made /ToUnicode 30 0 R >>"
        found = read(b"BT /F1 12 Tf <0102> Tj <101112> Tj <202122> Tj <03> Tj (z) Tj ET",
                     fonts={"F1": font}, more={30: cmap})
        # A code the map does not name is read by the font's encoding.
        self.assertEqual(found.shown, "HiabcXYY\u03a9\U0001f600z")
        self.assertEqual(found.undecoded, 0)

    def test_a_tounicode_map_of_a_composite_font_is_read_by_two_byte_codes(self):
        found = pdf_text.read(composite_page(b"BT /F1 10 Tf <000100020003> Tj <001000110012> Tj <00200021> Tj ET"))
        self.assertEqual((found.shown, found.undecoded), ("Hi abc\u03a9ff", 0))
        # The map is packed, and its codes are found although the font's encoding says nothing of their length.
        font = COMPOSITE.replace(b"/Encoding /Identity-H", b"/Encoding 32 0 R")
        file = one_page(b"BT /F1 10 Tf <00010002> Tj ET", fonts={"F1": font},
                        more={30: packed(TWO_BYTE_MAP.split(b"stream\n")[1].split(b"\nendstream")[0]),
                              31: DESCENDANT, 32: stream(b"an encoding of its own")})
        self.assertEqual(pdf_text.read(file).shown, "Hi")

    def test_codes_of_two_lengths_are_told_apart_by_the_codespace_ranges(self):
        cmap = unicode_map(b"3 beginbfchar <41> <0061> <8140> <4E00> <42> <0062> endbfchar",
                           b"<00> <80> <8140> <9FFC>")
        font = COMPOSITE.replace(b"/Encoding /Identity-H", b"/Encoding /90ms-RKSJ-H")
        found = read(b"BT /F1 10 Tf <41814042> Tj ET", fonts={"F1": font}, more={30: cmap, 31: DESCENDANT})
        self.assertEqual(found.shown, "a\u4e00b")

    def test_a_code_the_map_does_not_name_is_marked_and_its_string_counted(self):
        found = pdf_text.read(composite_page(b"BT /F1 10 Tf <00010999> Tj <0002> Tj ET"))
        self.assertEqual((found.shown, found.undecoded), ("H\ufffdi", 1))

    def test_a_composite_font_without_a_map_is_not_read_and_its_strings_are_counted(self):
        font = COMPOSITE.replace(b"/ToUnicode 30 0 R", b"")
        found = read(b"BT /F1 10 Tf <00010002> Tj [<0003> -400 <0004>] TJ ET /F2 10 Tf BT (read) Tj ET",
                     fonts={"F1": font, "F2": FONT}, more={31: DESCENDANT})
        self.assertEqual((found.shown, found.undecoded), ("read", 3))

    def test_a_composite_font_whose_codes_are_utf_16_is_read_without_a_map(self):
        font = COMPOSITE.replace(b"/ToUnicode 30 0 R", b"").replace(b"/Identity-H", b"/UniJIS-UTF16-H")
        found = read(b"BT /F1 10 Tf <00480069 3042> Tj ET", fonts={"F1": font}, more={31: DESCENDANT})
        self.assertEqual((found.shown, found.undecoded), ("Hi\u3042", 0))

    def test_a_simple_font_is_read_by_its_encoding(self):
        def font(entries):
            return b"<< /Type /Font /Subtype /Type1 /BaseFont /Made %s >>" % entries

        text = b"BT /F1 12 Tf (caf\xe9 \x93x\x94 \x80 \xa4 '`) Tj ET"
        for name, entries, wanted in (
                ("WinAnsi", b"/Encoding /WinAnsiEncoding", "caf\u00e9 \u201cx\u201d \u20ac \u00a4 '`"),
                ("MacRoman", b"/Encoding /MacRomanEncoding", "caf\u00c8 \u00ecx\u00ee \u00c4 \u00a7 '`"),
                ("Standard", b"/Encoding /StandardEncoding", "caf\u00d8 x  \u2044 \u2019\u2018"),
                ("an unknown one is Latin-1", b"/Encoding /MacExpertEncoding", "caf\u00e9 x  \u00a4 '`"),
                ("none is Latin-1", b"", "caf\u00e9 x  \u00a4 '`"),
                ("a base encoding", b"/Encoding << /BaseEncoding /MacRomanEncoding >>",
                 "caf\u00c8 \u00ecx\u00ee \u00c4 \u00a7 '`")):
            with self.subTest(name):
                self.assertEqual(read(text, fonts={"F1": font(entries)}).shown, wanted)
        # One of the standard Latin fonts with no /Encoding has the standard one; no other font is taken to.
        for name, wanted in ((b"/Type1 /BaseFont /ABCDEF+Times-Roman", "it\u2019s fi\u2014"),
                             (b"/Type1 /BaseFont /Helvetica-Bold", "it\u2019s fi\u2014"),
                             (b"/Type1 /BaseFont /TimesNewRomanPSMT", "it's \u00ae\u00d0"),
                             (b"/TrueType /BaseFont /Courier", "it's \u00ae\u00d0"),
                             (b"/Type1 /BaseFont /Symbol", "it's \u00ae\u00d0")):
            with self.subTest(name):
                font = b"<< /Type /Font /Subtype " + name + b" >>"
                self.assertEqual(read(b"BT /F1 12 Tf (it's \xae\xd0) Tj ET", fonts={"F1": font}).shown, wanted)

    def test_differences_are_read_by_their_glyph_names(self):
        font = (b"<< /Type /Font /Subtype /Type1 /BaseFont /Made /Encoding << /BaseEncoding /WinAnsiEncoding "
                b"/Differences [1 /H /e /l /o 39 /quotesingle /uni20AC /u1F600 /f_f_i /a.sc /afii10017 "
                b"200 /Omega /eacute /space /zero /emdash /fi] >> >>")
        found = read(b"BT /F1 12 Tf <0102030304> Tj (' \\050 \\051 \\052 \\053 \\054) Tj <C8C9CACBCCCD> Tj (x) Tj ET",
                     fonts={"F1": font})
        self.assertEqual(found.shown, "Hello' \u20ac \U0001f600 ffi a \u0410\u03a9\u00e9 0\u2014fix")
        self.assertEqual(found.undecoded, 0)

    def test_a_string_with_a_glyph_name_that_is_not_known_is_counted_and_read_as_latin_1(self):
        font = (b"<< /Type /Font /Subtype /Type1 /BaseFont /Made /Encoding << /Differences "
                b"[65 /g17 /.notdef 97 /a] >> >>")
        found = read(b"BT /F1 12 Tf (AB) Tj (a) Tj (Ca) Tj ET", fonts={"F1": font})
        self.assertEqual((found.shown, found.undecoded), ("ABaCa", 1))

    def test_resources_are_inherited_from_the_pages_above_and_a_form_has_its_own(self):
        found = pdf_text.read(form_file())
        # The page's F1 comes from two levels up; the form's own F1 reads the code of "A" as another letter.
        self.assertEqual(found.shown, "A on the page\n\u03a9 in the form\nA after")
        self.assertEqual((found.streams, found.not_read), (2, None))

    def test_a_form_without_resources_uses_those_of_what_draws_it_and_its_matrix_places_it(self):
        form = stream(b"BT /F1 10 Tf 0 0 Td (in the form) Tj ET", b"/Subtype /Form /Matrix [1 0 0 1 200 700]")
        image = stream(b"BT (not content) Tj ET", b"/Subtype /Image /Width 1 /Height 1")
        found = read(b"BT /F1 10 Tf 72 700 Td (before) Tj ET /Fm1 Do /Im1 Do /None Do /Fm1 Do",
                     resources=b"/XObject << /Fm1 30 0 R /Im1 31 0 R >>", more={30: form, 31: image})
        self.assertEqual((found.shown, found.streams), ("before in the form in the form", 2))

    def test_the_widths_of_a_simple_font_say_whether_two_runs_are_one_word(self):
        font = (b"<< /Type /Font /Subtype /TrueType /BaseFont /Made /Encoding /WinAnsiEncoding /FirstChar 97 "
                b"/Widths [600 600 30 0 R] /FontDescriptor << /MissingWidth 250 >> >>")
        found = read(b"BT /F1 10 Tf 72 700 Td (ab) Tj 12 0 Td (c) Tj 6 0 Td (a) Tj 8.5 0 Td (z) Tj 2.5 0 Td (b) Tj "
                     b"20 0 Td (c) Tj ET", fonts={"F1": font}, more={30: b"600"})
        self.assertEqual(found.shown, "abca zb c")


class Unseen(unittest.TestCase):
    def test_normal_text_is_shown_beside_text_that_is_unseen(self):
        found = read(UNSEEN)
        self.assertEqual(found.shown, "seen one\nseen two")
        self.assertEqual(found.unseen, "mode three\nwhite\ntiny")

    def test_text_drawn_in_rendering_mode_three_or_seven_is_unseen(self):
        for mode, hidden in ((0, False), (1, False), (2, False), (3, True), (4, False), (5, False), (6, False),
                             (7, True)):
            with self.subTest(mode=mode):
                found = read(b"BT /F1 12 Tf %d Tr (text) Tj ET" % mode)
                self.assertEqual((found.shown, found.unseen), ("", "text") if hidden else ("text", ""))

    def test_text_in_a_font_under_one_unit_is_unseen_whatever_the_matrix(self):
        for size, hidden in ((b"0.99", True), (b"0", True), (b"-0.5", True), (b".001", True), (b"1", False),
                             (b"1.0", False), (b"6", False), (b"-8", False)):
            with self.subTest(size=size):
                found = read(b"BT /F1 %s Tf 100 0 0 100 72 700 Tm (text) Tj ET" % size)
                self.assertEqual((found.shown, found.unseen), ("", "text") if hidden else ("text", ""))

    def test_text_drawn_before_any_font_is_set_is_unseen(self):
        found = read(b"BT 72 700 Td (no font) Tj ET")
        self.assertEqual((found.shown, found.unseen), ("", "no font"))

    def test_white_text_is_unseen(self):
        for colour, hidden in ((b"1 g", True), (b"1 1 1 rg", True), (b"0 0 0 0 k", True), (b"0.99 g", True),
                               (b"1.0 1.0 0.985 rg", True), (b"/DeviceRGB cs 1 1 1 sc", True),
                               (b"/DeviceGray cs 1 scn", True), (b"/DeviceCMYK cs 0 0 0 0 sc", True),
                               (b"/Cs1 cs 1 1 1 scn", True), (b"/Cs2 cs 1 sc", True),
                               (b"0 g", False), (b"0.9 g", False), (b"1 1 0 rg", False), (b"0 0 0 1 k", False),
                               (b"1 1 1 1 k", False), (b"1 G 1 1 1 RG", False), (b"/DeviceRGB cs", False),
                               (b"1 g /DeviceRGB cs", False), (b"/DeviceRGB cs 1 sc", False),
                               (b"/Pattern cs /P1 scn", False), (b"/Cs3 cs 1 sc", False),
                               (b"/Cs4 cs 1 1 1 sc", False), (b"1 g 0 g", False), (b"/RGB cs 1 1 1 sc", False),
                               (b"/G cs 1 sc", False), (b"/CalRGB cs 1 1 1 sc", False)):
            with self.subTest(colour=colour):
                found = read(colour + b" BT /F1 12 Tf (text) Tj ET",
                             resources=b"/ColorSpace << /Cs1 [/ICCBased 30 0 R] /Cs2 [/CalGray << >>] "
                                       b"/Cs3 [/Indexed /DeviceRGB 1 <000000FFFFFF>] /Cs4 [/Lab << >>] "
                                       b"/RGB [/Lab << >>] >>",
                             more={30: stream(b"a colour profile", b"/N 3")})
                self.assertEqual((found.shown, found.unseen), ("", "text") if hidden else ("text", ""))

    def test_the_paint_that_the_rendering_mode_uses_is_the_one_that_counts(self):
        for paint, hidden in ((b"1 g 0 Tr", True), (b"1 g 4 Tr", True), (b"1 g 1 Tr", False), (b"1 G 1 Tr", True),
                              (b"1 G 5 Tr", True), (b"1 G 0 Tr", False), (b"1 g 2 Tr", False), (b"1 G 2 Tr", False),
                              (b"1 g 1 G 2 Tr", True), (b"1 1 1 rg 0 0 0 0 K 6 Tr", True)):
            with self.subTest(paint=paint):
                found = read(paint + b" BT /F1 12 Tf (text) Tj ET")
                self.assertEqual((found.shown, found.unseen), ("", "text") if hidden else ("text", ""))

    def test_text_with_no_opacity_is_unseen(self):
        states = {30: b"<< /Type /ExtGState /ca 0 >>", 31: b"<< /ca 1 /CA 0.0 >>", 32: b"<< /ca 0.5 >>",
                  33: b"<< /Font [10 0 R 0.5] >>"}
        for content, hidden in ((b"/Clear gs", True), (b"/Clear gs /Half gs", False), (b"/Stroke gs", False),
                                (b"/Stroke gs 1 Tr", True), (b"/Half gs", False), (b"/None gs", False),
                                (b"q /Clear gs Q", False)):
            with self.subTest(content=content):
                found = read(content + b" BT /F1 12 Tf (text) Tj ET", more=states,
                             resources=b"/ExtGState << /Clear 30 0 R /Stroke 31 0 R /Half 32 0 R >>")
                self.assertEqual((found.shown, found.unseen), ("", "text") if hidden else ("text", ""))
        # A font and its size can be set by gs as well.
        found = read(b"/Tiny gs BT (text) Tj ET", more=states, resources=b"/ExtGState << /Tiny 33 0 R >>")
        self.assertEqual((found.shown, found.unseen), ("", "text"))

    def test_q_and_Q_save_and_restore_what_hides_text(self):
        found = read(b"BT /F1 12 Tf 72 700 Td (one) Tj ET q 1 g 3 Tr BT 72 680 Td (two) Tj ET Q "
                     b"BT 72 660 Td (three) Tj ET q q 1 1 1 rg Q BT 72 640 Td (four) Tj ET Q Q Q "
                     b"BT 72 620 Td (five) Tj ET")
        self.assertEqual((found.shown, found.unseen), ("one\nthree\nfour\nfive", "two"))

    def test_what_a_form_sets_does_not_outlast_it_and_what_is_set_before_it_holds_in_it(self):
        form = stream(b"BT /F1 12 Tf 72 680 Td (in the form) Tj ET q 0 g 0 Tr", b"/Subtype /Form")
        found = read(b"BT /F1 12 Tf 72 700 Td (before) Tj ET 3 Tr /Fm1 Do BT 72 660 Td (after) Tj ET Q 0 Tr "
                     b"BT 72 640 Td (seen) Tj ET",
                     resources=b"/XObject << /Fm1 30 0 R >>", more={30: form})
        self.assertEqual((found.shown, found.unseen), ("before\nseen", "in the form\nafter"))

    def test_the_two_texts_each_keep_their_own_spaces_and_lines(self):
        found = read(b"BT /F1 12 Tf 72 700 Td (seen) Tj 3 Tr ( hidden) Tj 0 Tr ( seen again) Tj "
                     b"3 Tr 0 -14 Td (hidden below) Tj ET")
        self.assertEqual((found.shown, found.unseen), ("seen seen again", " hidden\nhidden below"))


class WhatIsNotRead(unittest.TestCase):
    def test_an_encrypted_file_is_not_read_and_said(self):
        content = {1: b"<< /Type /Catalog /Pages 2 0 R >>", 2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                   3: b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
                   4: stream(WORDS), 5: FONT, 9: b"<< /Filter /Standard /V 2 /R 3 /O (o) /U (u) /P -44 >>"}
        for name, file in (
                ("in the trailer", pdf(content, b"<< /Root 1 0 R /Encrypt 9 0 R >>")),
                ("written in the trailer itself", pdf(content, b"<< /Root 1 0 R /Encrypt << /Filter /Standard >> >>")),
                ("in a cross-reference stream", pdf({**content, 8: stream(
                    b"\x00" * 30, b"/Type /XRef /Size 10 /W [1 2 1] /Root 1 0 R /Encrypt 9 0 R")}, b"")),
                ("in an earlier trailer", pdf(content, b"<< /Root 1 0 R /Encrypt 9 0 R >>") +
                 b"trailer\n<< /Root 1 0 R >>\n")):
            with self.subTest(name):
                found = pdf_text.read(file)
                self.assertEqual((found.shown, found.unseen, found.streams), ("", "", 0))
                self.assertEqual(found.not_read, "is encrypted, so its text was not read")
        self.assertEqual(pdf_text.read(pdf(content, b"<< /Root 1 0 R /Encrypt null >>")).shown, "Hello world")

    def test_the_catalogue_is_the_one_a_cross_reference_stream_names_when_there_is_no_trailer(self):
        file = pdf({1: b"<< /Type /Catalog /Pages 2 0 R >>", 2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                    3: b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
                    4: stream(b"BT /F1 12 Tf (the page of the file) Tj ET"), 5: FONT,
                    6: stream(b"\x00" * 40, b"/Type /XRef /Size 30 /W [1 2 1] /Root 1 0 R"),
                    20: b"<< /Type /Catalog /Pages 21 0 R >>", 21: b"<< /Type /Pages /Kids [22 0 R] /Count 1 >>",
                    22: b"<< /Type /Page /Parent 21 0 R /Contents 23 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
                    23: stream(b"BT /F1 12 Tf (a page of another catalogue) Tj ET")}, b"")
        self.assertNotIn(b"trailer", file)
        self.assertEqual(pdf_text.read(file).shown, "the page of the file")

    def test_a_file_with_no_page_tree_is_read_stream_by_stream(self):
        font = b"<< /Type /Font /Subtype /Type1 /Encoding << /Differences [65 /Omega] >> >>"
        cut = pdf({3: b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 6 0 R >> >> >>",
                   4: packed(b"BT /F1 12 Tf 72 700 Td (A first) Tj ET"), 6: font,
                   7: stream(b"BT /F1 12 Tf 3 Tr (A second) Tj ET", b"/Subtype /Form"),
                   8: stream(b"BT (in an image) Tj ET", b"/Subtype /Image"),
                   9: stream(b"begincmap BT (in a map) Tj ET endcmap"),
                   10: stream(b"no text operators here at all"),
                   11: stream(b"BT (in a font file) Tj ET", b"/Length1 20")}, b"")
        found = pdf_text.read(cut)
        self.assertEqual((found.shown, found.unseen, found.streams), ("\u03a9 first", "\u03a9 second", 2))
        self.assertIsNone(found.not_read)

    def test_a_file_cut_before_its_trailer_is_read_by_its_catalogue(self):
        file = pages([b"BT /F1 12 Tf (first page) Tj ET", b"BT /F1 12 Tf (second page) Tj ET"], trailer=b"")
        self.assertNotIn(b"trailer", file)
        self.assertEqual(pdf_text.read(file).shown, "first page\nsecond page")

    def test_a_page_that_is_in_no_page_tree_is_not_read_when_there_is_a_tree(self):
        file = pages([b"BT /F1 12 Tf (in the tree) Tj ET"])
        file += b"50 0 obj\n<< /Type /Page /Contents 51 0 R >>\nendobj\n51 0 obj\n" + stream(
            b"BT /F1 12 Tf (left out of it) Tj ET") + b"\nendobj\n"
        self.assertEqual(pdf_text.read(file).shown, "in the tree")

    def test_bytes_that_hold_no_object_are_said_to_hold_none(self):
        for data in (b"", b"%PDF-1.7\n", b"just some text", bytes(1000), b"%PDF-1.7\n1 0 obj\n<< /Type "):
            with self.subTest(data=data[:20]):
                found = pdf_text.read(data)
                self.assertEqual((found.shown, found.unseen, found.streams), ("", "", 0))
                self.assertEqual(found.not_read, "holds no object that this reader could find, so no text was read")

    def test_bytes_given_as_a_bytearray_or_a_memoryview_are_read(self):
        file = one_page(WORDS)
        self.assertEqual(pdf_text.read(bytearray(file)).shown, "Hello world")
        self.assertEqual(pdf_text.read(memoryview(file)).shown, "Hello world")


class Limits(unittest.TestCase):
    def test_no_more_streams_are_unpacked_than_max_streams(self):
        file = pages([b"BT /F1 12 Tf (page %d) Tj ET" % number for number in range(1, 6)])
        found = pdf_text.read(file, max_streams=2)
        self.assertEqual((found.shown, found.streams), ("page 1\npage 2", 2))
        self.assertEqual(found.not_read, "holds more than 2 streams, so only the first 2 were read")
        whole = pdf_text.read(file, max_streams=5)
        self.assertEqual((whole.streams, whole.not_read), (5, None))
        none = pdf_text.read(file, max_streams=0)
        self.assertEqual((none.shown, none.streams), ("", 0))
        self.assertIn("holds more than 0 streams", none.not_read)

    def test_a_stream_that_unpacks_to_far_more_than_max_stream_bytes_is_read_to_that_bound(self):
        megabyte = 1024 * 1024
        packer = zlib.compressobj()
        body = packer.compress(b"BT /F1 12 Tf 72 700 Td (the start) Tj ET\n")
        for _ in range(96):
            body += packer.compress(b" " * megabyte)
        body += packer.compress(b"\nBT /F1 12 Tf 72 600 Td (the end) Tj ET") + packer.flush()
        file = one_page(stream(body, b"/Filter /FlateDecode"))
        self.assertLess(len(file), 200_000)  # 96 megabytes, packed small
        tracemalloc.start()
        try:
            started = time.perf_counter()
            found = pdf_text.read(file, max_stream_bytes=megabyte)
            took = time.perf_counter() - started
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(found.shown, "the start")
        self.assertEqual(found.not_read, "holds a stream that unpacks to more than 1048576 bytes, so only its "
                                         "first 1048576 were read")
        self.assertLess(peak, 12 * megabyte)
        self.assertLess(took, support.time_limit(5))
        whole = pdf_text.read(file, max_stream_bytes=128 * megabyte, max_unpacked_bytes=128 * megabyte)
        self.assertEqual((whole.shown, whole.not_read), ("the start\nthe end", None))

    def test_a_stream_of_each_other_filter_is_read_to_the_bound_as_well(self):
        text = b"BT /F1 12 Tf 72 700 Td (the start) Tj ET\n" + b" " * 200_000 + b"\nBT 72 600 Td (the end) Tj ET"
        for name, body, entries in (
                ("hex", binascii.hexlify(text) + b">", b"/Filter /ASCIIHexDecode"),
                ("base 85", base64.a85encode(text) + b"~>", b"/Filter /ASCII85Decode"),
                ("base 85, all zeros", b"z" * 500_000 + b"~>", b"/Filter /ASCII85Decode"),
                ("LZW", lzw(text), b"/Filter /LZWDecode"),
                ("run lengths", run_lengths(text), b"/Filter /RunLengthDecode"),
                ("none", text, b""),
                ("a chain", zlib.compress(binascii.hexlify(text) + b">"), b"/Filter [/FlateDecode /ASCIIHexDecode]")):
            with self.subTest(name):
                found = pdf_text.read(one_page(stream(body, entries)), max_stream_bytes=10_000)
                self.assertEqual(found.shown, "" if "zeros" in name else "the start")
                self.assertIn("unpacks to more than 10000 bytes, so only its first 10000 were read", found.not_read)
                if "zeros" not in name:
                    whole = pdf_text.read(one_page(stream(body, entries)))
                    self.assertEqual((whole.shown, whole.not_read), ("the start\nthe end", None))

    def test_all_streams_together_are_read_to_max_unpacked_bytes(self):
        contents = [b"BT /F1 12 Tf 72 700 Td (page %d) Tj ET" % number + b" " * 100_000 +
                    b"BT 72 600 Td (its end) Tj ET" for number in range(1, 7)]
        found = pdf_text.read(pages([packed(content) for content in contents]), max_unpacked_bytes=250_000)
        self.assertEqual(found.shown, "page 1\nits end\npage 2\nits end\npage 3")
        self.assertEqual(found.not_read, "unpacks to more than 250000 bytes of streams in all, so only the first "
                                         "250000 were read")
        whole = pdf_text.read(pages([packed(content) for content in contents]))
        self.assertEqual((whole.shown.count("its end"), whole.not_read), (6, None))

    def test_a_form_drawn_again_counts_again_towards_max_unpacked_bytes(self):
        form = stream(b"BT /F1 12 Tf (form) Tj ET" + b" " * 50_000, b"/Subtype /Form")
        file = one_page(b"/Fm1 Do " * 100, resources=b"/XObject << /Fm1 30 0 R >>", more={30: form})
        found = pdf_text.read(file, max_unpacked_bytes=1_000_000)
        self.assertEqual(found.shown.count("form"), 19)
        self.assertEqual(found.streams, 2)  # the page and the form, however often it is drawn
        self.assertIn("unpacks to more than 1000000 bytes of streams in all", found.not_read)

    def test_text_drawn_in_many_small_pieces_is_all_handed_back(self):
        content = b"BT /F1 9 Tf 72 700 Td " + b"".join(
            b"(%c) Tj " % (65 + at % 26) + (b"3 Tr (-) Tj 0 Tr " if at % 100 == 0 else b"") for at in range(30_000))
        found = read(content + b"ET")
        # What is drawn unseen takes its room on the line, so the seen text has a gap there.
        self.assertEqual(found.shown, "".join(chr(65 + at % 26) + ("" if at % 100 else " ") for at in range(30_000)))
        self.assertEqual(found.unseen, " ".join("-" * 300))  # each a hundred letters from the one before

    def test_no_more_characters_are_handed_back_than_max_chars(self):
        content = (b"BT /F1 12 Tf 72 700 Td (" + b"word " * 200 + b") Tj 3 Tr 0 -14 Td (" + b"veiled " * 200 +
                   b") Tj ET")
        found = pdf_text.read(one_page(content), max_chars=1200)
        self.assertEqual((len(found.shown), len(found.unseen)), (1000, 200))
        self.assertEqual(found.not_read, "draws more than 1200 characters of text, so only the first 1200 were read")
        exact = pdf_text.read(one_page(content), max_chars=2400)
        self.assertEqual((len(exact.shown), len(exact.unseen), exact.not_read), (1000, 1400, None))
        none = pdf_text.read(one_page(content), max_chars=0)
        self.assertEqual((none.shown, none.unseen), ("", ""))

    def test_forms_within_forms_are_drawn_to_a_depth_and_no_further(self):
        own = stream(b"BT /F1 12 Tf (deep) Tj ET /Fm1 Do", b"/Subtype /Form /Resources << /XObject << /Fm1 30 0 R >> "
                                                            b"/Font << /F1 10 0 R >> >>")
        found = read(b"/Fm1 Do", resources=b"/XObject << /Fm1 30 0 R >>", more={30: own})
        self.assertEqual(found.shown.count("deep"), pdf_text.MAX_FORM_DEPTH)

    def test_a_form_that_draws_itself_many_times_over_ends(self):
        own = stream(b"BT /F1 12 Tf (x) Tj ET " + b"/Fm1 Do " * 8,
                     b"/Subtype /Form /Resources << /XObject << /Fm1 30 0 R >> /Font << /F1 10 0 R >> >>")
        started = time.perf_counter()
        found = read(b"/Fm1 Do", resources=b"/XObject << /Fm1 30 0 R >>", more={30: own})
        self.assertLess(time.perf_counter() - started, support.time_limit(5))
        self.assertEqual(found.shown.count("x"), pdf_text.MAX_FORM_DRAWS)
        self.assertEqual(found.not_read, f"draws forms more than {pdf_text.MAX_FORM_DRAWS} times, so the forms after "
                                         "that were not read")

    def test_an_object_stream_that_claims_more_than_it_holds_is_read_for_what_it_holds(self):
        file = object_stream_file().replace(b"/N 4", b"/N 4000000000")
        self.assertEqual(pdf_text.read(file).shown, "kept in an object stream")
        far = object_stream_file().replace(b"/First ", b"/First 9")
        self.assertIsNone(pdf_text.read(far).not_read)

    def test_a_page_tree_that_leads_back_to_itself_ends(self):
        file = pdf({1: b"<< /Type /Catalog /Pages 2 0 R >>",
                    2: b"<< /Type /Pages /Kids [3 0 R 2 0 R 6 0 R 3 0 R] /Resources 2 0 R /Count 9 >>",
                    3: b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
                    4: stream(WORDS), 5: FONT, 6: b"<< /Type /Pages /Kids [2 0 R 6 0 R] >>", 7: b"7 0 R"})
        found = pdf_text.read(file)
        self.assertEqual((found.shown, found.streams, found.not_read), ("Hello world", 1, None))


class BrokenFiles(unittest.TestCase):
    """No file makes the reader raise, and none makes it fail inside and say so: a cut or damaged file is read
    for what is left of it."""

    def check(self, data):
        found = pdf_text.read(data)
        self.assertIsInstance(found, pdf_text.PdfText)
        self.assertIsInstance(found.shown, str)
        self.assertIsInstance(found.unseen, str)
        if found.not_read is not None:
            self.assertNotIn(FAILED, found.not_read)
        return found

    def test_a_failure_inside_the_reader_is_said_and_not_raised(self):
        def fails(self):
            self.shown.parts.append("read before it failed")
            raise RecursionError("too deep")

        run = pdf_text._Reader.run
        pdf_text._Reader.run = fails
        try:
            found = pdf_text.read(one_page(WORDS))
        finally:
            pdf_text._Reader.run = run
        self.assertEqual(found.shown, "read before it failed")
        self.assertEqual(found.not_read, FAILED + " (RecursionError), so only a part of its text was read")
        self.assertEqual(pdf_text.read("no bytes at all").not_read,
                         FAILED + " (TypeError), so only a part of its text was read")

    def test_the_whole_fixtures_are_read_without_a_failure(self):
        wanted = {"words": "Hello world", "packed": "Hello world", "chain": "packed in a chain",
                  "hex": "packed in a chain", "runs": "packed in a chain", "predictor": "packed in a chain",
                  "object stream": "kept in an object stream", "map": "Hiabc", "composite": "Hiab",
                  "differences": "Hello'", "wrong length": "Hello world", "no tree": "Hello world",
                  "pages": "first page\nsecond page", "lines": "one\ntwo\nthree\nfour",
                  "strings": "a(b)c AB (nested (twice)) \\Hex"}
        for name, file in fixtures().items():
            with self.subTest(name):
                found = self.check(file)
                if name in wanted:
                    self.assertEqual(found.shown, wanted[name])
        self.assertEqual(self.check(fixtures()["colours"]).unseen, "a b")
        self.assertEqual(self.check(fixtures()["lzw"]).shown.count("packed in a chain"), 40)

    def test_no_fixture_cut_at_any_length_raises(self):
        for name, file in fixtures().items():
            step = max(1, len(file) // 400)
            for cut in range(0, len(file), step):
                with self.subTest(name, cut=cut):
                    self.check(file[:cut])
        file = fixtures()["packed"]
        for cut in range(len(file)):  # and one of them at every length there is
            with self.subTest("packed, at every length", cut=cut):
                self.check(file[:cut])

    def test_no_fixture_with_bytes_changed_raises(self):
        rng = random.Random(20261224)
        for name, file in fixtures().items():
            for _ in range(250):
                changed = bytearray(file)
                for _ in range(rng.choice((1, 1, 2, 4, 16))):
                    changed[rng.randrange(len(changed))] = rng.choice((rng.randrange(256), 0x28, 0x29, 0x3C, 0x3E,
                                                                       0x5B, 0x5D, 0x2F, 0x30, 0x39, 0x20, 0x5C))
                with self.subTest(name, changed=bytes(changed)):
                    self.check(bytes(changed))

    def test_no_fixture_with_a_piece_cut_out_or_written_twice_raises(self):
        rng = random.Random(4)
        for name, file in fixtures().items():
            for _ in range(60):
                start = rng.randrange(len(file))
                end = min(len(file), start + rng.randrange(1, 200))
                for changed in (file[:start] + file[end:], file[:end] + file[start:]):
                    with self.subTest(name, start=start, end=end):
                        self.check(changed)

    def test_content_of_random_tokens_does_not_raise(self):
        rng = random.Random(99)
        tokens = [b"BT", b"ET", b"Tf", b"Tj", b"TJ", b"'", b'"', b"Td", b"TD", b"Tm", b"T*", b"Tc", b"Tw", b"Tz",
                  b"TL", b"Tr", b"q", b"Q", b"cm", b"gs", b"Do", b"g", b"rg", b"k", b"G", b"RG", b"K", b"cs", b"CS",
                  b"sc", b"scn", b"SC", b"SCN", b"BI", b"ID", b"EI", b"/F1", b"/F2", b"/Fm1", b"/GS1", b"/Cs1",
                  b"/DeviceRGB", b"(text)", b"(a\\", b"(un(closed)", b"<41>", b"<4", b"<", b">", b"[", b"]",
                  b"<<", b">>", b"{", b"}", b")", b"0", b"1", b"-1", b"12", b"0.5", b"1e9", b"1" * 400,
                  b"-" + b"9" * 400, b"." * 3, b"1000", b"-300", b"%c\n", b"true", b"null", b"\x00", b"\xff"]
        form = stream(b"BT /F1 9 Tf (in the form) Tj ET q /Fm1 Do", b"/Subtype /Form /Matrix [0 0 0 0 0 0]")
        for _ in range(400):
            content = b" ".join(rng.choice(tokens) for _ in range(rng.randrange(1, 80)))
            with self.subTest(content=content):
                self.check(one_page(content, fonts={"F1": FONT, "F2": COMPOSITE},
                                    resources=b"/XObject << /Fm1 32 0 R >> "
                                              b"/ExtGState << /GS1 << /ca 0 /Font [10 0 R 1e400] >> >> "
                                              b"/ColorSpace << /Cs1 [/ICCBased 33 0 R] >>",
                                    more={30: TWO_BYTE_MAP, 31: DESCENDANT, 32: form, 33: stream(b"", b"/N 4")}))

    def test_objects_of_the_wrong_kind_in_every_place_do_not_raise(self):
        wrong = (b"null", b"true", b"7", b"-3.5", b"(text)", b"/Name", b"[]", b"[[[]]]", b"<< >>", b"99 0 R", b"3 0 R",
                 b"4 0 R", b"[1 0 R 2 0 R 3 0 R 4 0 R 5 0 R]", b"1" + b"0" * 30, b"<< /Kids 2 0 R /Font 3 0 R >>")
        whole = form_file()
        keys = (b"/Pages", b"/Kids", b"/Resources", b"/Font", b"/XObject", b"/Contents", b"/Encoding", b"/Differences",
                b"/Matrix", b"/Subtype", b"/Length", b"/F1", b"/Fm1", b"/Type", b"/Root", b"/BBox", b"/Parent")
        for key in keys:
            for value in wrong:
                with self.subTest(key=key, value=value):
                    self.assertIn(key, whole)
                    self.check(whole.replace(key, key + b" " + value + b" /Was"))
        composite = fixtures()["composite"]
        for key in (b"/DescendantFonts", b"/ToUnicode", b"/W", b"/DW", b"/Encoding", b"/Subtype"):
            for value in wrong:
                with self.subTest(key=key, value=value):
                    self.assertIn(key, composite)
                    self.check(composite.replace(key, key + b" " + value + b" /Was"))

    def test_maps_and_packed_streams_that_are_wrong_do_not_raise(self):
        maps = (b"beginbfchar <01> endbfchar", b"beginbfrange <01> <02> endbfrange", b"beginbfrange <02> <01> <0041>",
                b"1 beginbfrange <00000000> <FFFFFFFF> <0041> endbfrange", b"beginbfrange <00> <FF> [] endbfrange",
                b"beginbfrange <00> <FF> [<41> [<42>] (c) /d 5] endbfrange", b"beginbfchar <41> <D800> endbfchar",
                b"beginbfrange <00> <FF> <DBFFDFFF> endbfrange", b"beginbfchar <> <> <0102030405> <41> endbfchar",
                b"begincodespacerange <> <> <00> <FFFF> <0000000000> <FFFFFFFFFF> endcodespacerange",
                b"beginbfchar <41> /space <42> /nosuchglyph endbfchar", b"endbfchar endbfrange ] ] [ beginbfchar (",
                b"beginbfrange <41> <FFFF> <FFFF> endbfrange beginbfchar <42> <00> endbfchar")
        for body in maps:
            for font in (b"<< /Type /Font /Subtype /TrueType /ToUnicode 30 0 R >>", COMPOSITE):
                with self.subTest(body=body, font=font[:40]):
                    self.check(one_page(b"BT /F1 12 Tf (AB\x00\xff) Tj <0041FFFF00420000> Tj ET", fonts={"F1": font},
                                        more={30: unicode_map(body), 31: DESCENDANT}))
        packings = ((b"/Filter /ASCII85Decode", b"uuuuu~>"), (b"/Filter /ASCII85Decode", b"abzcd~>"),
                    (b"/Filter /ASCII85Decode", b"<~"), (b"/Filter /ASCIIHexDecode", b"4"),
                    (b"/Filter /LZWDecode", b""),
                    (b"/Filter /LZWDecode", b"\xff" * 50), (b"/Filter /LZWDecode", bytes.fromhex("80") + b"\x7f" * 9),
                    (b"/Filter /LZWDecode /DecodeParms << /EarlyChange 0 >>", lzw(WORDS)),
                    (b"/Filter /RunLengthDecode", b"\x05ab"), (b"/Filter /RunLengthDecode", b"\xff"),
                    (b"/Filter /FlateDecode", b"x\x9c\x00"), (b"/Filter /FlateDecode", b""),
                    (b"/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 0 >>", zlib.compress(WORDS)),
                    (b"/Filter /FlateDecode /DecodeParms << /Predictor 15 /Columns 7 >>", zlib.compress(WORDS)),
                    (b"/Filter /FlateDecode /DecodeParms << /Predictor 2 /Colors 3 /Columns 5 >>",
                     zlib.compress(WORDS)),
                    (b"/Filter /FlateDecode /DecodeParms << /Predictor 14 /Colors 4 /BitsPerComponent 16 "
                     b"/Columns 3 >>",
                     zlib.compress(bytes(range(256)) * 3)),
                    (b"/Filter /FlateDecode /DecodeParms [7 /Name << /Predictor (text) >>]", zlib.compress(WORDS)),
                    (b"/Filter [/FlateDecode [/FlateDecode] 5 0 R]", zlib.compress(WORDS)), (b"/Filter 4 0 R", WORDS))
        for entries, body in packings:
            with self.subTest(entries=entries, body=body[:20]):
                self.check(one_page(stream(body, entries)))

    def test_hostile_shapes_are_read_in_bounded_time(self):
        font = COMPOSITE.replace(b"/ToUnicode 30 0 R", b"/ToUnicode 30 0 R /W 5")
        shapes = {
            "arrays within arrays": b"1 0 obj " + b"[" * 300_000,
            "dictionaries within dictionaries": b"1 0 obj " + b"<< /A " * 200_000,
            "parentheses within parentheses": b"1 0 obj " + b"(" * 600_000,
            "objects that never end": b"1 0 obj [ 2 0 obj << " * 80_000,
            "objects with no value": b"1 0 obj\n" * 150_000,
            "a string that never ends in each object": b"1 0 obj (\\(" * 40_000 + b"a" * 300_000,
            "hex strings that never end": b"1 0 obj <4" * 100_000,
            "streams that never end": b"1 0 obj << >> stream\n" * 60_000,
            "numbers of many digits": b"1 0 obj [" + (b"9" * 5000 + b" ") * 200 + b"] endobj",
            "trailers": b"trailer << /Root " * 100_000,
            "references in a ring": pdf({1: b"2 0 R", 2: b"3 0 R", 3: b"1 0 R"}, b"<< /Root 1 0 R >>"),
            "content of open arrays": one_page(b"BT /F1 12 Tf " + b"[" * 400_000 + b"(x)] TJ ET"),
            "content of open strings": one_page(b"BT /F1 12 Tf " + b"(" * 400_000 + b"Tj ET"),
            "content of states saved": one_page(b"q " * 300_000 + b"BT /F1 12 Tf (x) Tj ET " + b"Q " * 300_000),
            "content of escapes": one_page(b"BT /F1 12 Tf (" + b"\\\\\\1" * 200_000 + b") Tj ET"),
            "content of comments": one_page(b"%\n" * 400_000 + b"BT /F1 12 Tf (x) Tj ET"),
            "content of numbers and no operator": one_page(b"1 " * 500_000),
            "content of letters placed one by one": one_page(b"BT /F1 9 Tf " + b"1 0 Td (x) Tj " * 60_000 + b"ET"),
            "matrices that grow without end": one_page(b"BT /F1 9 Tf " + b"1e30 0 0 1e30 1e30 1e30 cm (x) Tj " * 5000),
            "a map of ranges": one_page(
                b"BT /F1 9 Tf " + b"<0041FFFF> Tj " * 20_000 + b"ET", fonts={"F1": font},
                more={30: unicode_map(b"beginbfrange " + b"<0000> <FFFF> <0041> " * 30_000 + b"endbfrange"),
                      31: DESCENDANT.replace(b"/W [", b"/W [0 65535 1e300 7 [" + b"1 " * 50_000 + b"] ")}),
            "predictor rows of one byte": one_page(stream(
                zlib.compress(b"\x04\x01" * 400_000), b"/Filter /FlateDecode /DecodeParms << /Predictor 15 >>")),
        }
        for name, data in shapes.items():
            with self.subTest(name):
                started = time.perf_counter()
                self.check(data)
                self.assertLess(time.perf_counter() - started, support.time_limit(5))


if __name__ == "__main__":
    unittest.main()
