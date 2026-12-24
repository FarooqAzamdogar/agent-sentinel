"""other_archives.py: what is read of a 7z and of a rar archive, from the file's bytes.

The archives are kept at the end of this file, as base64, so that no test needs a program that makes them:

  * `tar_*.7z` were made by bsdtar 3.8.9 (the tar.exe of Windows 11), `rar_*.rar` by RAR 7.23;
  * `hand_*` were written by hand from the formats' descriptions, for what those two programs do not write:
    RAR 1.5 to 4 at all, RAR 5 with symbolic links, and the 7z forms that 7-Zip writes and bsdtar does not
    (members packed as one stream, an LZMA stream with no end mark, an x86 filter, encryption). Where one of
    them holds a member that is encrypted or packed with rar's own compression, only its headers are true: the
    contents are bytes that stand for such contents.

Before it was put here, each was listed with `bsdtar -tvf`, and the rar ones with `rar lt` too; of the three
whose list of members is encrypted, both programs say that it is. Each member that other_archives hands back
was compared with what `bsdtar -xO` unpacks. The one exception is a member of hand_rar4.rar with a Cyrillic
name, which bsdtar cannot name on a PC whose code page is 1252: RAR listed it under that name.

The writers below (seven_z, rar_5 and rar_4) are for the tests of the limits, which need archives that claim
what no program writes. A test holds them to the archives that bsdtar and RAR listed, byte for byte. Of what
the tests write with them beyond that, bsdtar was asked once about the large archives of one test, and unpacks
their members as written; the rest no other program has read.
"""

import base64
import binascii
import bz2
import dataclasses
import inspect
import io
import lzma
import os
import random
import struct
import tempfile
import time
import tracemalloc
import unittest
import zlib
from unittest import mock

import support
from agent_sentinel import other_archives

README = b"# Notes\n\nRead this first. It says what the tool does.\n"
RUN = b'#!/bin/sh\necho "run the tool"\npython tool.py "$@"\n'
TOOL = b'import sys\n\n\ndef main():\n    print("tool", sys.argv[1:])\n\n\nmain()\n'
ONE_UP = b"# Written one folder up\n"
THE_THREE = [("notes/readme.md", README), ("run.sh", RUN), ("tool.py", TOOL)]
TEXT_AND_SCRIPTS = (".md", ".txt", ".sh", ".py")


def texts(name):
    return name.endswith(TEXT_AND_SCRIPTS)


def everything(name):
    return True


def stored(name):
    """The bytes of an archive kept in this file."""
    return base64.b64decode(ARCHIVES[name])


def of_bytes(data, wanted=texts, **limits):
    """What read() says of a file with these bytes, without the file: read() opens it and hands it on so.
    For the tests that read thousands of damaged archives."""
    bounds = {"max_entries": 5_000, "max_member_bytes": 256 * 1024, "max_members_read": 40,
              "max_unpacked_bytes": 64 * 1024 * 1024, "max_header_bytes": 16 * 1024 * 1024, **limits}
    return other_archives._read_open(io.BytesIO(data), len(data), wanted, other_archives._Limits(
        bounds["max_entries"], bounds["max_member_bytes"], bounds["max_members_read"],
        bounds["max_unpacked_bytes"], bounds["max_header_bytes"]))


def names(listing):
    return [entry.name for entry in listing.entries]


# ---- a 7z archive, written by hand (7zFormat.txt) ------------------------------------------------------------

COPY, LZMA, LZMA2, X86 = b"\x00", b"\x03\x01\x01", b"\x21", b"\x03\x03\x01\x03"
DEFLATE, BZIP2 = b"\x04\x01\x08", b"\x04\x02\x02"
LZMA_64K = bytes([0x5D]) + struct.pack("<I", 1 << 16)  # lc 3, lp 0, pb 2, and a dictionary of 64 KiB
LZMA2_64K = bytes([8])  # the one byte that says how large a dictionary an LZMA2 stream needs
A_FILE = (0o100644 << 16) | 0x8000 | 0x20  # attributes: a Unix mode above, and the mark that it is there
A_FOLDER = (0o040755 << 16) | 0x8000 | 0x10
A_LINK = (0o120777 << 16) | 0x8000 | 0x20


def number(value):
    """A number as 7z writes it."""
    for extra in range(8):
        if value < 1 << (8 * extra + 7 - extra):
            first = (0xFF << (8 - extra)) & 0xFF | (value >> (8 * extra))
            return bytes([first]) + (value & ((1 << (8 * extra)) - 1)).to_bytes(extra, "little")
    return b"\xff" + value.to_bytes(8, "little")


def checksum(data):
    return struct.pack("<I", binascii.crc32(data))


def bits(flags):
    out = bytearray((len(flags) + 7) // 8)
    for index, flag in enumerate(flags):
        if flag:
            out[index >> 3] |= 0x80 >> (index & 7)
    return bytes(out)


def packed_as(coders, members, pack=None, **claims):
    """A folder of a 7z archive: its coders as a row, the one whose work is undone last first; the contents of
    its members; what packs them. `claims` set what the header says in place of the truth: `size` (what the
    folder unpacks to), `packed_size`, `member_sizes`, and `as_7zip=False` for the coders in the row's order."""
    whole = b"".join(members)
    return {"coders": coders, "packed": whole if pack is None else pack(whole), "size": len(whole),
            "members": members, "member_sizes": [len(member) for member in members], "crc": checksum(whole),
            "as_7zip": True, **claims}


def coders_of(folder):
    """As 7-Zip writes them: the coder that takes the packed stream first, each next one taking the one before."""
    row = folder["coders"][::-1] if folder["as_7zip"] else folder["coders"]
    out = number(len(row))
    for method, properties in row:
        out += bytes([len(method) | (0x20 if properties else 0)]) + method
        if properties:
            out += number(len(properties)) + properties
    for index in range(1, len(row)):
        out += (number(index) + number(index - 1)) if folder["as_7zip"] else (number(index - 1) + number(index))
    return out


def streams_of(folders, position=0, members=True):
    out = b"\x06" + number(position) + number(len(folders)) + b"\x09"
    out += b"".join(number(one.get("packed_size", len(one["packed"]))) for one in folders) + b"\x00"
    out += b"\x07\x0b" + number(len(folders)) + b"\x00" + b"".join(coders_of(one) for one in folders)
    out += b"\x0c" + b"".join(number(one["size"]) * len(one["coders"]) for one in folders)
    out += b"\x0a\x01" + b"".join(one["crc"] for one in folders) + b"\x00"
    if members:
        out += b"\x08\x0d" + b"".join(number(len(one["member_sizes"])) for one in folders)
        out += b"\x09" + b"".join(number(size) for one in folders for size in one["member_sizes"][:-1])
        digests = [checksum(member) for one in folders if len(one["members"]) != 1 for member in one["members"]]
        if digests:
            out += b"\x0a\x01" + b"".join(digests)
        out += b"\x00"
    return out + b"\x00"


def files_of(files, count=None):
    """files: (name, "file" or "empty" or "folder", attributes), in the archive's order."""
    out = b"\x05" + number(len(files) if count is None else count)
    without = [kind != "file" for _, kind, _ in files]
    if any(without):
        vector = bits(without)
        out += b"\x0e" + number(len(vector)) + vector
        if any(kind == "empty" for _, kind, _ in files):
            vector = bits([kind == "empty" for _, kind, _ in files if kind != "file"])
            out += b"\x0f" + number(len(vector)) + vector
    written = b"\x00" + b"".join(name.encode("utf-16-le") + b"\x00\x00" for name, _, _ in files)
    out += b"\x11" + number(len(written)) + written
    attributes = b"\x01\x00" + b"".join(struct.pack("<I", attribute) for _, _, attribute in files)
    return out + b"\x15" + number(len(attributes)) + attributes + b"\x00"


def seven_z(folders, files, count=None, wraps=0, header=None, header_size=None):
    """The bytes of a 7z archive. `count`: how many members it says it has; `wraps`: how many times its list
    of members is kept as a copied stream within itself; `header`: its list of members, written elsewhere;
    `header_size`: the size it claims for that list."""
    packed = b"".join(one["packed"] for one in folders)
    tail = b"\x01\x04" + streams_of(folders) + files_of(files, count) + b"\x00" if header is None else header
    for _ in range(wraps):
        inner = packed_as([(COPY, b"")], [tail])
        position = len(packed)
        packed += tail
        tail = b"\x17" + streams_of([inner], position, members=False)
    start = struct.pack("<QQ", len(packed), len(tail) if header_size is None else header_size) + checksum(tail)
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + checksum(start) + start + packed + tail


THREE_AND_TWO = [("notes/readme.md", "file", A_FILE), ("run.sh", "file", A_FILE), ("tool.py", "file", A_FILE),
                 ("empty.txt", "empty", A_FILE), ("notes", "folder", A_FOLDER)]


def lzma1(data):
    packer = lzma.LZMACompressor(format=lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16, "lc": 3, "lp": 0, "pb": 2}])
    return packer.compress(data) + packer.flush()


def lzma2(data, x86=False):
    filters = ([{"id": lzma.FILTER_X86}] if x86 else []) + [{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 16}]
    packer = lzma.LZMACompressor(format=lzma.FORMAT_RAW, filters=filters)
    return packer.compress(data) + packer.flush()


def deflate(data):
    packer = zlib.compressobj(6, zlib.DEFLATED, -15)
    return packer.compress(data) + packer.flush()


def lines(count, seed):
    """Text that packs well and is no run of one line: `count` bytes of it."""
    source = random.Random(seed)
    words = ("read", "the", "notes", "first", "then", "run", "tool", "with", "one", "file", "name")
    text = bytearray()
    while len(text) < count:
        text += " ".join(source.choice(words) for _ in range(source.randint(3, 12))).encode() + b"\n"
    return bytes(text[:count])


# ---- rar archives, written by hand (technote.txt of RAR 4, "RAR 5.0 archive format") -----------------------

RAR_4, RAR_5 = b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00"
# Two names as RAR 3 and 4 write them in Unicode: the plain name, a zero, the Unicode name packed against it.
# The first as a Russian Windows wrote it (the plain name in code page 866); RAR 7.23 shows them as below.
CYRILLIC = b"notes\\\xa7\xa0\xac\xa5\xe2\xaa\xa8.md\x00\x04\xf7\x04\x82\x90B\x80\x90\xc0\x01"
CYRILLIC_SHOWN = "notes/\u0437\u0430\u043c\u0435\u0442\u043a\u0438.md"
ACCENTS = b'notes\\c?ur ? ??? na?ve.md\x00 \xee\x05S\x01\x01a\x01; \x80m"!\x010\xef\x03'
ACCENTS_SHOWN = "notes/c\u0153ur \u0161 \u20ac\u20ac\u2122 na\u00efve.md"
SCRAMBLED = bytes((index * 7 + 3) & 0xFF for index in range(40))  # stands for packed or encrypted contents


def block_4(kind, flags, body, data=b""):
    """A block of RAR 1.5 to 4: a 16-bit checksum, its kind, flags and size, the rest, and the data after it."""
    rest = struct.pack("<BHH", kind, flags, 7 + len(body)) + body
    return struct.pack("<H", binascii.crc32(rest) & 0xFFFF) + rest + data


def file_4(name, data=b"", *, unpacked=None, method=0x30, flags=0, system=2, attributes=0x20, salt=b"",
           packed=None, kind=0x74):
    raw = name if isinstance(name, bytes) else name.encode("utf-8")
    packed = len(data) if packed is None else packed
    unpacked = len(data) if unpacked is None else unpacked
    body = struct.pack("<IIBIIBBHI", packed & 0xFFFFFFFF, unpacked & 0xFFFFFFFF, system, binascii.crc32(data),
                       0x5B8C7B00, 29, method, len(raw), attributes)
    if flags & 0x100:
        body += struct.pack("<II", packed >> 32, unpacked >> 32)
    return block_4(kind, flags | 0x8000, body + raw + salt, data)


def rar_4(*blocks, flags=0):
    return RAR_4 + block_4(0x73, flags, bytes(6)) + b"".join(blocks)


END_4 = block_4(0x7B, 0x4000, b"")


def vint(value):
    """A number as RAR 5 writes it."""
    out = bytearray()
    while value > 0x7F:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    return bytes(out) + bytes([value])


def block_5(kind, body, extra=b"", data=b"", flags=0, data_size=None):
    """A block of RAR 5: a checksum, its size, kind and flags, the sizes of what follows, the rest, the data."""
    flags |= (0x01 if extra else 0) | (0x02 if data or data_size is not None or kind in (2, 3) else 0)
    fields = vint(kind) + vint(flags) + (vint(len(extra)) if extra else b"")
    if flags & 0x02:
        fields += vint(len(data) if data_size is None else data_size)
    sized = vint(len(fields + body + extra)) + fields + body + extra
    return struct.pack("<I", binascii.crc32(sized)) + sized + data


def record_5(kind, body):
    return vint(len(vint(kind) + body)) + vint(kind) + body


def leads_to(kind, target, flags=0):
    """The record of a RAR 5 header that says where a link leads: 1 a Unix link, 2 a Windows link, 3 a junction."""
    return record_5(5, vint(kind) + vint(flags) + vint(len(target.encode())) + target.encode())


def file_5(name, data=b"", *, unpacked=None, method=0, file_flags=0, system=1, attributes=0o100644, extra=b"",
           flags=0, data_size=None, kind=2):
    unpacked = len(data) if unpacked is None else unpacked
    body = vint(file_flags | 0x04) + vint(unpacked) + vint(attributes) + struct.pack("<I", binascii.crc32(data))
    body += vint(method << 7) + vint(system) + vint(len(name.encode())) + name.encode()
    return block_5(kind, body, extra, data, flags, data_size)


def rar_5(*blocks, flags=0):
    return RAR_5 + block_5(1, vint(flags)) + b"".join(blocks)


END_5 = block_5(5, vint(0))


class WithAFolder(unittest.TestCase):
    """A test that reads archives as files: each is written to a folder that is gone when the test ends."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name

    def path_of(self, name, data=None):
        path = os.path.join(self.folder, name)
        with open(path, "wb") as file:
            file.write(stored(name) if data is None else data)
        return path

    def read(self, name, wanted=texts, data=None, **limits):
        return other_archives.read(self.path_of(name, data), wanted, **limits)


class TheKindOfAFile(WithAFolder):
    def test_the_first_bytes_say_which_of_the_two_a_file_is(self):
        self.assertEqual(other_archives.kind_of(b"7z\xbc\xaf\x27\x1c\x00\x04"), other_archives.SEVEN_Z)
        self.assertEqual(other_archives.kind_of(b"Rar!\x1a\x07\x00\xcf"), other_archives.RAR)
        self.assertEqual(other_archives.kind_of(b"Rar!\x1a\x07\x01\x00"), other_archives.RAR)
        for start in (b"", b"7z", b"7z\xbc\xaf\x27", b"Rar!", b"Rar!\x1a\x07", b"Rar!\x1a\x07\x01\x01",
                      b"Rar!\x1a\x07\x02\x00", b"PK\x03\x04", b"MZ\x90\x00", b"plain text"):
            with self.subTest(start=start):
                self.assertIsNone(other_archives.kind_of(start))
        for name in ARCHIVES:
            with self.subTest(archive=name):
                kind = other_archives.SEVEN_Z if name.endswith(".7z") else other_archives.RAR
                self.assertEqual(other_archives.kind_of(stored(name)[:other_archives.START_BYTES]), kind)

    def test_a_file_that_is_neither_and_a_file_that_cannot_be_opened_give_nothing(self):
        self.assertIsNone(self.read("notes.md", data=b"# Notes\n"))
        self.assertIsNone(self.read("empty.7z", data=b""))
        self.assertIsNone(self.read("almost.rar", data=b"Rar!\x1a\x07\x03\x00" + bytes(64)))
        self.assertIsNone(self.read("zipped.7z", data=b"PK\x03\x04" + bytes(64)))
        self.assertIsNone(other_archives.read(os.path.join(self.folder, "missing.7z"), texts))
        self.assertIsNone(other_archives.read(self.folder, texts))  # a folder

    def test_the_kind_is_said_with_what_was_read(self):
        self.assertEqual(self.read("tar_store.7z").kind, other_archives.SEVEN_Z)
        self.assertEqual(self.read("rar_stored.rar").kind, other_archives.RAR)
        self.assertEqual(self.read("hand_rar4.rar").kind, other_archives.RAR)

    def test_the_bounds_are_the_ones_the_scan_is_written_for(self):
        parameters = inspect.signature(other_archives.read).parameters
        self.assertEqual(list(parameters)[:2], ["path", "wanted"])
        bounds = {name: parameter.default for name, parameter in parameters.items()
                  if parameter.kind is parameter.KEYWORD_ONLY}
        self.assertEqual(bounds, {"max_entries": 5_000, "max_member_bytes": 256 * 1024, "max_members_read": 40,
                                  "max_unpacked_bytes": 64 * 1024 * 1024, "max_header_bytes": 16 * 1024 * 1024})
        entry = other_archives.Entry("notes/readme.md", 54, False, False, "", False)
        self.assertEqual(dataclasses.astuple(entry), ("notes/readme.md", 54, False, False, "", False))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            entry.name = "other"
        self.assertEqual(dataclasses.asdict(other_archives.Listing(other_archives.RAR)), {
            "kind": "rar", "entries": [], "members": [], "names_encrypted": False, "contents_not_read": 0,
            "not_read": None})


class A7zArchive(WithAFolder):
    def test_a_7z_archive_lists_its_members_and_their_sizes(self):
        listing = self.read("tar_store.7z")
        self.assertEqual([(entry.name, entry.size, entry.is_dir) for entry in listing.entries],
                         [("notes/readme.md", 54, False), ("run.sh", 50, False), ("tool.py", 66, False),
                          ("notes", 0, True)])
        self.assertFalse(any(entry.is_link or entry.encrypted or entry.link_to for entry in listing.entries))
        self.assertEqual((listing.names_encrypted, listing.contents_not_read, listing.not_read), (False, 0, None))

    def test_the_contents_are_read_of_each_way_of_packing_that_python_reads(self):
        for name in ("tar_store.7z", "tar_lzma1.7z", "tar_lzma2.7z", "tar_deflate.7z", "tar_bzip2.7z"):
            with self.subTest(archive=name):
                listing = self.read(name)
                self.assertEqual(listing.members, THE_THREE)
                self.assertEqual(names(listing), ["notes/readme.md", "run.sh", "tool.py", "notes"])
                self.assertEqual((listing.contents_not_read, listing.not_read), (0, None))

    def test_members_packed_in_a_way_python_does_not_read_are_listed_and_counted(self):
        listing = self.read("tar_ppmd.7z")
        self.assertEqual([(entry.name, entry.size) for entry in listing.entries],
                         [("notes/readme.md", 54), ("run.sh", 50), ("tool.py", 66), ("notes", 0)])
        self.assertEqual((listing.members, listing.contents_not_read, listing.not_read), ([], 3, None))
        # Only the members wanted are counted.
        self.assertEqual(self.read("tar_ppmd.7z", lambda name: name == "run.sh").contents_not_read, 1)
        self.assertEqual(self.read("tar_ppmd.7z", lambda name: False).contents_not_read, 0)

    def test_members_packed_as_one_stream_are_each_read(self):
        for name in ("hand_solid.7z", "hand_copied.7z"):
            with self.subTest(archive=name):
                listing = self.read(name)
                self.assertEqual(listing.members, THE_THREE)
                self.assertEqual([(entry.name, entry.size, entry.is_dir) for entry in listing.entries],
                                 [("notes/readme.md", 54, False), ("run.sh", 50, False), ("tool.py", 66, False),
                                  ("empty.txt", 0, False), ("notes", 0, True)])
                self.assertEqual((listing.contents_not_read, listing.not_read), (0, None))

    def test_large_members_packed_as_one_stream_are_read_over_many_steps(self):
        # Written here (and unpacked the same by bsdtar 3.8.9, asked once): the streams are unpacked a piece at
        # a time, and a member begins and ends within pieces.
        first, second, third = lines(150_000, 1), lines(70_000, 2), lines(300_000, 3)
        files = [("big.txt", "file", A_FILE), ("notes/guide.md", "file", A_FILE), ("long.md", "file", A_FILE)]
        ways = {"copy": ((COPY, b""), None), "lzma": ((LZMA, LZMA_64K), lzma1), "lzma2": ((LZMA2, LZMA2_64K), lzma2),
                "deflate": ((DEFLATE, b""), deflate), "bzip2": ((BZIP2, b""), bz2.compress)}
        for way, (coder, pack) in ways.items():
            with self.subTest(way=way):
                archive = seven_z([packed_as([coder], [first, second, third], pack)], files)
                listing = self.read("large.7z", lambda name: name.endswith(".md"), data=archive)
                self.assertEqual([entry.size for entry in listing.entries], [150_000, 70_000, 300_000])
                self.assertEqual(listing.members, [("notes/guide.md", second), ("long.md", third[:256 * 1024])])
                self.assertEqual((listing.contents_not_read, listing.not_read), (0, None))
                listing = self.read("large.7z", everything, data=archive, max_member_bytes=100_001)
                self.assertEqual(listing.members, [("big.txt", first[:100_001]), ("notes/guide.md", second),
                                                   ("long.md", third[:100_001])])
                # Unpacking stops where the last member wanted ends: 220000 bytes reach the second.
                listing = self.read("large.7z", lambda name: name == "notes/guide.md", data=archive,
                                    max_unpacked_bytes=220_000)
                self.assertEqual((listing.members, listing.not_read), ([("notes/guide.md", second)], None))
                listing = self.read("large.7z", lambda name: name.endswith(".md"), data=archive,
                                    max_unpacked_bytes=220_000)
                self.assertEqual((listing.members, listing.contents_not_read), ([("notes/guide.md", second)], 1))
                self.assertIn("unpacks to more than 220000 bytes", listing.not_read)

    def test_only_the_members_wanted_are_handed_back_and_the_name_is_asked_in_lower_case(self):
        asked = []

        def scripts(name):
            asked.append(name)
            return name.endswith(".sh")

        for name in ("hand_solid.7z", "tar_lzma2.7z"):
            with self.subTest(archive=name):
                self.assertEqual(self.read(name, scripts).members, [("run.sh", RUN)])
        self.assertEqual(self.read("hand_solid.7z", lambda name: name == "tool.py").members, [("tool.py", TOOL)])
        self.assertEqual(self.read("hand_solid.7z", lambda name: False).members, [])
        shouting = seven_z([packed_as([(COPY, b"")], [README])], [("Notes/README.MD", "file", A_FILE)])
        self.assertEqual(self.read("shouting.7z", scripts, data=shouting).members, [])
        self.assertIn("notes/readme.md", asked)
        self.assertEqual(self.read("shouting.7z", data=shouting).members, [("Notes/README.MD", README)])

    def test_a_packed_list_of_members_is_unpacked(self):
        for name in ("hand_packed_header.7z", "tar_lzma1.7z"):
            with self.subTest(archive=name):
                data = stored(name)
                where, size = struct.unpack("<QQ", data[12:28])
                self.assertEqual(data[32 + where], 0x17)  # the list of members is kept packed
                self.assertNotIn("readme".encode("utf-16-le"), data)
                listing = self.read(name)
                self.assertEqual(listing.members, THE_THREE)
                self.assertIsNone(listing.not_read)

    def test_a_stream_with_no_end_mark_is_read_to_the_size_the_archive_gives(self):
        # 7-Zip ends an LZMA stream where the contents end, with no mark. Python's own LZMA writer adds one.
        listing = self.read("hand_no_end_mark.7z")
        self.assertEqual(listing.members, [("notes/readme.md", README), ("run.sh", RUN)])
        self.assertEqual((listing.contents_not_read, listing.not_read), (0, None))

    def test_an_x86_filter_is_undone_and_before_a_stream_with_no_end_mark_costs_the_last_member(self):
        listing = self.read("hand_x86_filter.7z", everything)
        code = b"\x55\x89\xe5\xe8\x10\x00\x00\x00\x90\x90\xe8\x20\x00\x00\x00\xc3" * 4
        self.assertEqual(names(listing), ["notes/readme.md", "lib.bin", "run.sh", "tool.py"])
        # The first two are behind the filter and LZMA2, the last two behind the filter and such an LZMA stream:
        # the library keeps the stream's last bytes back, so the member that ends it is not handed back short.
        self.assertEqual(listing.members, [("notes/readme.md", README), ("lib.bin", code), ("run.sh", RUN)])
        self.assertEqual((listing.contents_not_read, listing.not_read), (1, None))
        self.assertEqual(self.read("hand_x86_filter.7z", lambda name: name == "run.sh").contents_not_read, 0)

    def test_the_coders_are_followed_by_what_feeds_what_and_not_by_their_order(self):
        # 7-Zip writes the coder that takes the packed stream first, and bsdtar reads only that order. The
        # format lets the order be the other one: no program was at hand to say that this archive is right.
        code = b"\x55\x89\xe5\xe8\x10\x00\x00\x00\x90\x90\xe8\x20\x00\x00\x00\xc3" * 4
        files = [("notes/readme.md", "file", A_FILE), ("lib.bin", "file", A_FILE)]
        for as_7zip in (True, False):
            with self.subTest(as_7zip=as_7zip):
                folder = packed_as([(X86, b""), (LZMA2, LZMA2_64K)], [README, code], lambda data: lzma2(data, True),
                                   as_7zip=as_7zip)
                listing = self.read("order.7z", everything, data=seven_z([folder], files))
                self.assertEqual(listing.members, [("notes/readme.md", README), ("lib.bin", code)])
                self.assertEqual((listing.contents_not_read, listing.not_read), (0, None))

    def test_an_encrypted_list_of_members_says_only_that_it_is_one(self):
        listing = self.read("hand_names_encrypted.7z")
        self.assertTrue(listing.names_encrypted)
        self.assertEqual((listing.entries, listing.members, listing.contents_not_read), ([], [], 0))
        self.assertEqual(listing.not_read, "keeps the list of its members encrypted, so nothing in it was read")

    def test_an_encrypted_member_is_marked_and_counted_as_not_read(self):
        listing = self.read("hand_member_encrypted.7z")
        self.assertEqual([(entry.name, entry.size, entry.encrypted) for entry in listing.entries],
                         [("notes/readme.md", 54, False), ("secret.md", 40, True)])
        self.assertEqual(listing.members, [("notes/readme.md", README)])
        self.assertEqual((listing.names_encrypted, listing.contents_not_read, listing.not_read), (False, 1, None))

    def test_links_say_where_they_lead_and_a_name_that_leads_out_is_listed_as_written(self):
        listing = self.read("tar_links.7z")
        self.assertEqual([(entry.name, entry.is_link, entry.link_to) for entry in listing.entries],
                         [("notes/readme.md", False, ""), ("latest.md", True, "notes/readme.md"),
                          ("outside", True, "../../elsewhere/keys"), ("../x.md", False, ""), ("run.sh", False, "")])
        # A link's contents are where it leads: they are not handed back as a member's, whatever its name.
        self.assertEqual(listing.members, [("notes/readme.md", b"# Notes\n\nRead this first.\n"),
                                           ("../x.md", ONE_UP), ("run.sh", b"#!/bin/sh\necho run\n")])
        self.assertEqual((listing.contents_not_read, listing.not_read), (0, None))
        # Where a link leads is read whether or not any member is wanted.
        self.assertEqual(self.read("tar_links.7z", lambda name: False).entries, listing.entries)

    def test_a_link_whose_contents_cannot_be_read_has_no_target(self):
        folder = packed_as([(b"\x03\x04\x01", bytes(5))], [b"notes/readme.md"])  # PPMd, by its name only
        listing = self.read("link.7z", data=seven_z([folder], [("latest.md", "file", A_LINK)]))
        self.assertEqual(listing.entries, [other_archives.Entry("latest.md", 15, False, True, "", False)])
        self.assertEqual((listing.members, listing.contents_not_read), ([], 0))

    def test_names_are_read_in_any_alphabet(self):
        # Written here and by no other program: a 7z name is in UTF-16, the lowest byte first.
        written = ["notes/\u0437\u0430\u043c\u0435\u0442\u043a\u0438.md", "notes/\u4e2d\u6587 \U0001f600.md", "run.sh"]
        archive = seven_z([packed_as([(COPY, b"")], [README, RUN, TOOL])], [(name, "file", A_FILE) for name in written])
        listing = self.read("names.7z", data=archive)
        self.assertEqual(names(listing), written)
        self.assertEqual(listing.members, list(zip(written, [README, RUN, TOOL])))

    def test_an_archive_of_nothing_holds_nothing(self):
        listing = self.read("tar_empty.7z")
        self.assertEqual((listing.kind, listing.entries, listing.members, listing.not_read),
                         (other_archives.SEVEN_Z, [], [], None))


class ARar5Archive(WithAFolder):
    def test_a_rar_5_archive_lists_its_members_and_hands_back_those_that_are_stored(self):
        listing = self.read("rar_stored.rar")
        self.assertEqual([(entry.name, entry.size, entry.is_dir) for entry in listing.entries],
                         [("notes/readme.md", 54, False), ("run.sh", 50, False), ("tool.py", 66, False),
                          ("notes", 0, True)])
        self.assertEqual(listing.members, THE_THREE)
        self.assertFalse(any(entry.is_link or entry.encrypted or entry.link_to for entry in listing.entries))
        self.assertEqual((listing.names_encrypted, listing.contents_not_read, listing.not_read), (False, 0, None))
        self.assertEqual(self.read("rar_stored.rar", lambda name: name.endswith(".py")).members, [("tool.py", TOOL)])

    def test_compressed_members_are_listed_and_counted_as_not_read(self):
        listing = self.read("rar_packed.rar")
        self.assertEqual([(entry.name, entry.size) for entry in listing.entries], [("docs/guide.md", 696),
                                                                                   ("run.sh", 50)])
        self.assertEqual(listing.members, [("run.sh", RUN)])  # too small to compress: RAR stored it
        self.assertEqual((listing.contents_not_read, listing.not_read), (1, None))
        self.assertEqual(self.read("rar_packed.rar", lambda name: name.endswith(".sh")).contents_not_read, 0)

    def test_members_encrypted_with_a_password_are_marked_and_not_read(self):
        listing = self.read("rar_locked.rar")
        self.assertEqual([(entry.name, entry.size, entry.encrypted) for entry in listing.entries],
                         [("notes/readme.md", 54, True), ("run.sh", 50, True), ("tool.py", 66, True),
                          ("notes", 0, False)])
        self.assertEqual((listing.members, listing.names_encrypted, listing.contents_not_read), ([], False, 3))

    def test_encrypted_headers_say_only_that_they_are(self):
        listing = self.read("rar_hidden.rar")
        self.assertTrue(listing.names_encrypted)
        self.assertEqual((listing.entries, listing.members, listing.contents_not_read), ([], [], 0))
        self.assertEqual(listing.not_read, "keeps the list of its members encrypted, so nothing in it was read")

    def test_a_hard_link_and_a_copy_of_a_member_say_which_member(self):
        for name, link in (("rar_hard_link.rar", "same.md"), ("rar_copy.rar", "copy.md")):
            with self.subTest(archive=name):
                listing = self.read(name)
                self.assertEqual([(entry.name, entry.is_link, entry.link_to) for entry in listing.entries],
                                 [("notes/readme.md", False, ""), (link, True, "notes/readme.md")])
                self.assertEqual(listing.members, [("notes/readme.md", README)])
                self.assertEqual((listing.contents_not_read, listing.not_read), (0, None))

    def test_symbolic_links_a_junction_and_a_name_that_leads_out(self):
        listing = self.read("hand_rar5.rar")
        entry = other_archives.Entry
        self.assertEqual(listing.entries, [
            entry("notes/readme.md", 54, False, False, "", False),
            entry("latest.md", 0, False, True, "notes/readme.md", False),
            entry("outside", 0, False, True, "..\\..\\elsewhere\\keys", False),
            entry("joined", 0, True, True, "\\??\\C:\\elsewhere", False),
            entry("../x.md", 24, False, False, "", False),
            entry("tool.py", 66, False, False, "", False),
            entry("locked.md", 20, False, False, "", True),
            entry("notes", 0, True, False, "", False)])
        self.assertEqual(listing.members, [("notes/readme.md", README), ("../x.md", ONE_UP)])
        self.assertEqual((listing.contents_not_read, listing.not_read), (2, None))  # one compressed, one encrypted

    def test_one_volume_of_several_is_said_and_a_member_split_over_them_is_not_read(self):
        said = "is one volume of an archive in several, so only what this volume's headers say was looked at"
        first = self.read("rar_volume_first.rar")
        self.assertEqual([(entry.name, entry.size) for entry in first.entries], [("long.md", 1000)])
        self.assertEqual((first.members, first.contents_not_read, first.not_read), ([], 1, said))
        second = self.read("rar_volume_second.rar")
        self.assertEqual(names(second), ["long.md", "run.sh"])
        self.assertEqual((second.members, second.contents_not_read, second.not_read), ([("run.sh", RUN)], 1, said))

    def test_names_are_read_in_any_alphabet(self):
        # Written here and by no other program: a RAR 5 name is in UTF-8.
        written = ["notes/\u0437\u0430\u043c\u0435\u0442\u043a\u0438.md", "notes/\u4e2d\u6587 \U0001f600.md"]
        listing = self.read("names.rar", data=rar_5(file_5(written[0], README), file_5(written[1], RUN), END_5))
        self.assertEqual((names(listing), listing.members), (written, list(zip(written, [README, RUN]))))
        broken = rar_5(file_5("notes/r\u00e9sum\u00e9.md", README), END_5).replace("\u00e9".encode(), b"\xe9\x28")
        self.assertEqual(names(self.read("names.rar", data=broken)), ["notes/r\ufffd(sum\ufffd(.md"])

    def test_the_blocks_that_are_no_members_are_passed_over(self):
        # A comment, a recovery record, and a block that repeats the members' headers for a quick listing.
        data = stored("rar_extras.rar")
        self.assertGreater(data.count(b"run.sh"), 1)
        listing = self.read("rar_extras.rar")
        self.assertEqual(names(listing), ["notes/readme.md", "run.sh", "notes"])
        self.assertEqual(listing.members, [("notes/readme.md", README), ("run.sh", RUN)])
        self.assertEqual((listing.contents_not_read, listing.not_read), (0, None))


class ARar4Archive(WithAFolder):
    def test_a_rar_4_archive_lists_its_members_and_hands_back_those_that_are_stored(self):
        listing = self.read("hand_rar4.rar")
        entry = other_archives.Entry
        self.assertEqual(listing.entries, [
            entry("notes/readme.md", 54, False, False, "", False),
            entry("run.sh", 50, False, False, "", False),
            entry("tool.py", 66, False, False, "", False),
            entry("locked.md", 20, False, False, "", True),
            entry(CYRILLIC_SHOWN, 28, False, False, "", False),
            entry(ACCENTS_SHOWN, 21, False, False, "", False),
            entry("latest.md", 15, False, True, "notes/readme.md", False),
            entry("../x.md", 24, False, False, "", False),
            entry("notes", 0, True, False, "", False)])
        self.assertEqual(listing.members, [
            ("notes/readme.md", README), ("run.sh", RUN), (CYRILLIC_SHOWN, b"# Notes in another alphabet\n"),
            (ACCENTS_SHOWN, b"# Notes with accents\n"), ("../x.md", ONE_UP)])
        self.assertEqual((listing.contents_not_read, listing.not_read), (2, None))  # one compressed, one encrypted

    def test_a_name_written_only_in_the_systems_own_characters_is_still_a_name(self):
        for raw, name in ((b"notes\\r\x82sum\x82.md", "notes/r\u00e9sum\u00e9.md"),  # code page 437
                          ("notes\\r\u00e9sum\u00e9.md".encode("utf-8"), "notes/r\u00e9sum\u00e9.md"),
                          (b"C:\\up\\..\\x.md", "C:/up/../x.md")):
            with self.subTest(raw=raw):
                listing = self.read("names.rar", data=rar_4(file_4(raw, README), END_4))
                self.assertEqual((names(listing), listing.members), ([name], [(name, README)]))

    def test_a_unicode_name_that_is_cut_short_gives_what_is_there(self):
        plain = CYRILLIC.split(b"\x00")[0].decode("cp437").replace("\\", "/")
        for cut in range(1, len(CYRILLIC) + 1):
            with self.subTest(cut=cut):
                listing = self.read("names.rar", everything,
                                    data=rar_4(file_4(CYRILLIC[:cut], README, flags=0x200), END_4))
                name = listing.entries[0].name
                # The start of the name, or the plain name in a code page when no Unicode name is left.
                self.assertTrue(name and (CYRILLIC_SHOWN.startswith(name) or plain.startswith(name)), name)
                self.assertEqual(listing.members, [(name, README)])
        self.assertEqual(name, CYRILLIC_SHOWN)

    def test_encrypted_headers_say_only_that_they_are(self):
        listing = self.read("hand_rar4_hidden.rar")
        self.assertTrue(listing.names_encrypted)
        self.assertEqual((listing.entries, listing.members, listing.contents_not_read), ([], [], 0))
        self.assertEqual(listing.not_read, "keeps the list of its members encrypted, so nothing in it was read")

    def test_one_volume_of_several_is_said_and_a_member_split_over_them_is_not_read(self):
        listing = self.read("hand_rar4_volume.rar")
        self.assertEqual([(entry.name, entry.size) for entry in listing.entries], [("long.md", 4000)])
        self.assertEqual((listing.members, listing.contents_not_read), ([], 1))
        self.assertEqual(listing.not_read,
                         "is one volume of an archive in several, so only what this volume's headers say was looked at")

    def test_a_link_that_is_compressed_or_encrypted_has_no_target(self):
        for change in ({"method": 0x33}, {"flags": 0x04}):
            with self.subTest(change=change):
                link = file_4("latest.md", b"notes/readme.md", system=3, attributes=0o120777, **change)
                listing = self.read("link.rar", data=rar_4(link, END_4))
                self.assertEqual([(entry.is_link, entry.link_to) for entry in listing.entries], [(True, "")])
                self.assertEqual((listing.members, listing.contents_not_read), ([], 0))


class TheWritersOfThisFile(unittest.TestCase):
    """The archives these tests write are written as the ones that bsdtar and RAR listed."""

    def test_the_7z_writer_writes_the_archive_that_bsdtar_listed(self):
        copied = packed_as([(COPY, b"")], [README, RUN, TOOL])
        self.assertEqual(seven_z([copied], THREE_AND_TWO), stored("hand_copied.7z"))

    def test_the_rar_5_writer_writes_the_archive_that_rar_and_bsdtar_listed(self):
        salt = bytes(range(16))
        self.assertEqual(stored("hand_rar5.rar"), rar_5(
            file_5("notes/readme.md", README),
            file_5("latest.md", extra=leads_to(1, "notes/readme.md"), attributes=0o120777),
            file_5("outside", extra=leads_to(2, "..\\..\\elsewhere\\keys"), system=0, attributes=0x20),
            file_5("joined", extra=leads_to(3, "\\??\\C:\\elsewhere", 1), system=0, attributes=0x10, file_flags=0x01),
            file_5("../x.md", ONE_UP),
            file_5("tool.py", SCRAMBLED, unpacked=len(TOOL), method=3),
            file_5("locked.md", bytes(32), unpacked=20,
                   extra=record_5(1, vint(0) + vint(0) + bytes([15]) + salt + salt)),
            file_5("CMT", b"a note", kind=3),
            file_5("notes", attributes=0o040755, file_flags=0x01),
            END_5))

    def test_the_rar_4_writer_writes_the_archives_that_rar_and_bsdtar_listed(self):
        self.assertEqual(stored("hand_rar4.rar"), rar_4(
            file_4("notes\\readme.md", README),
            file_4("run.sh", RUN),
            file_4("tool.py", SCRAMBLED, unpacked=len(TOOL), method=0x33),
            file_4("locked.md", bytes(32), unpacked=20, flags=0x04 | 0x400, salt=bytes(range(8))),
            file_4(CYRILLIC, b"# Notes in another alphabet\n", flags=0x200),
            file_4(ACCENTS, b"# Notes with accents\n", flags=0x200),
            file_4("latest.md", b"notes/readme.md", system=3, attributes=0o120777),
            file_4("..\\x.md", ONE_UP),
            file_4("notes", flags=0xE0, attributes=0x10),
            END_4))
        self.assertEqual(stored("hand_rar4_volume.rar"),
                         rar_4(file_4("long.md", README, unpacked=4000, flags=0x02), END_4, flags=0x0101))
        self.assertEqual(stored("hand_rar4_hidden.rar")[:20], rar_4(flags=0x80))


class DamagedArchives(WithAFolder):
    # Small bounds, so that four megabytes are not unpacked a thousand times.
    SMALL = {"max_unpacked_bytes": 16 * 1024, "max_member_bytes": 4096}

    def checked(self, listing, name, what):
        """What every reading must hold to, whatever the bytes were."""
        self.assertIsNotNone(listing, f"{name} {what}")
        self.assertIsInstance(listing.entries, list)
        for entry in listing.entries:
            self.assertIsInstance(entry.name, str)
            self.assertGreaterEqual(entry.size, 0)
        for member, content in listing.members:
            self.assertIsInstance(member, str)
            self.assertIsInstance(content, bytes)
            self.assertLessEqual(len(content), self.SMALL["max_member_bytes"])
        self.assertGreaterEqual(listing.contents_not_read, 0)
        self.assertTrue(listing.not_read is None or (listing.not_read and listing.not_read[0].islower()))

    def test_no_archive_cut_at_any_length_makes_reading_fail(self):
        for name in ARCHIVES:
            data = stored(name)
            for cut in range(other_archives.START_BYTES, len(data)):
                self.checked(of_bytes(data[:cut], everything, **self.SMALL), name, f"cut at {cut}")
        # And as files, at some lengths.
        for name in ("tar_lzma1.7z", "hand_solid.7z", "rar_stored.rar", "hand_rar4.rar"):
            data = stored(name)
            for cut in range(0, len(data), 37):
                listing = self.read(name, everything, data=data[:cut], **self.SMALL)
                if cut >= other_archives.START_BYTES:
                    self.checked(listing, name, f"cut at {cut}")
                else:
                    self.assertIsNone(listing)

    def test_no_archive_with_bytes_changed_makes_reading_fail(self):
        source = random.Random(20261224)
        for name in ARCHIVES:
            data = stored(name)
            for index in range(other_archives.START_BYTES, len(data)):  # each byte, by one bit or by all
                changed = bytearray(data)
                changed[index] ^= source.choice((0x01, 0x80, 0xFF))
                self.checked(of_bytes(bytes(changed), everything, **self.SMALL), name, f"byte {index} changed")
            for round_ in range(20):  # some bytes at once, and a piece taken out or put in twice
                changed = bytearray(data)
                for _ in range(source.randint(2, 6)):
                    changed[source.randrange(other_archives.START_BYTES, len(data))] = source.randrange(256)
                self.checked(of_bytes(bytes(changed), everything, **self.SMALL), name, f"round {round_}")
                first = source.randrange(other_archives.START_BYTES, len(data))
                second = source.randrange(first, len(data))
                self.checked(of_bytes(data[:first] + data[second:], everything, **self.SMALL), name, "a piece out")
                self.checked(of_bytes(data[:second] + data[first:], everything, **self.SMALL), name, "a piece twice")

    def test_a_7z_archive_cut_short_says_that_its_list_of_members_is_gone(self):
        data = stored("tar_lzma2.7z")
        listing = self.read("cut.7z", data=data[:len(data) - 40])
        self.assertEqual((listing.entries, listing.members), ([], []))
        self.assertEqual(listing.not_read, "starts as a 7z archive and cannot be read as one (it ends before its "
                                           "list of members, which a 7z archive keeps at its end: the file is cut "
                                           "short)")
        listing = self.read("cut.7z", data=data[:20])
        self.assertEqual(listing.not_read,
                         "starts as a 7z archive and cannot be read as one (it ends within its first 32 bytes)")

    def test_a_rar_archive_cut_short_lists_what_comes_before_the_cut(self):
        for name in ("rar_stored.rar", "hand_rar4.rar"):
            with self.subTest(archive=name):
                data = stored(name)
                cut = data.index(b"python tool.py") + 5  # within the contents of run.sh
                listing = self.read(name, data=data[:cut])
                self.assertEqual(names(listing), ["notes/readme.md", "run.sh"])
                self.assertEqual((listing.members, listing.contents_not_read), ([("notes/readme.md", README)], 1))
                self.assertEqual(listing.not_read, "ends before its last member does (the file is cut short), so "
                                                   "only what comes before was looked at")

    def test_a_header_whose_checksum_does_not_match_is_read_and_said(self):
        said = "has a header whose checksum does not match, so what is listed of it may be wrong"
        for name, old, new in (("tar_store.7z", "run.sh".encode("utf-16-le"), "fun.sh".encode("utf-16-le")),
                               ("rar_stored.rar", b"run.sh", b"fun.sh"), ("hand_rar4.rar", b"run.sh", b"fun.sh")):
            with self.subTest(archive=name):
                listing = self.read(name, data=stored(name).replace(old, new))
                self.assertIn("fun.sh", names(listing))
                self.assertIn(("fun.sh", RUN), listing.members)
                self.assertEqual(listing.not_read, said)

    def test_a_list_of_members_that_is_not_one_is_said_in_plain_words(self):
        for header, why in ((b"\x05\x00", "its list of members is not written as the format says"),
                            (b"\x01\x04\x06", "its list of members ends early"),
                            (b"\x01\x05\x03\x11\x02\x00\x41\x00", "its list of members ends early")):
            with self.subTest(header=header):
                listing = self.read("odd.7z", data=seven_z([], [], header=header))
                self.assertEqual((listing.entries, listing.members), ([], []))
                self.assertEqual(listing.not_read, f"starts as a 7z archive and cannot be read as one ({why})")

    def test_a_rar_header_that_is_not_one_ends_the_reading_there(self):
        said = "holds a header that is not written as the format says, so only what comes before it was looked at"
        after = rar_5(file_5("notes/readme.md", README), struct.pack("<I", 0) + b"\x00\x02\x00" + bytes(40))
        listing = self.read("odd.rar", data=after)
        self.assertEqual((names(listing), listing.members), (["notes/readme.md"], [("notes/readme.md", README)]))
        self.assertEqual(listing.not_read, said)
        after = rar_4(file_4("notes\\readme.md", README), struct.pack("<HBHH", 0, 0x74, 0x8000, 3) + bytes(40))
        listing = self.read("odd.rar", data=after)
        self.assertEqual((names(listing), listing.members), (["notes/readme.md"], [("notes/readme.md", README)]))
        self.assertEqual(listing.not_read, said)


class TheLimits(WithAFolder):
    def within(self, seconds, megabytes, action):
        """What `action` gives, having taken no longer than said, and then, done once more, no more of Python's
        memory than said (what the packing libraries take for themselves is not counted)."""
        started = time.perf_counter()
        result = action()
        self.assertLess(time.perf_counter() - started, support.time_limit(seconds))
        tracemalloc.start()
        try:
            action()
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, megabytes * 1024 * 1024)
        return result

    def test_no_more_members_are_listed_than_max_entries(self):
        for name, first in (("tar_lzma1.7z", ["notes/readme.md", "run.sh"]),
                            ("hand_solid.7z", ["notes/readme.md", "run.sh"]),
                            ("rar_stored.rar", ["notes/readme.md", "run.sh"]),
                            ("hand_rar4.rar", ["notes/readme.md", "run.sh"])):
            with self.subTest(archive=name):
                listing = self.read(name, max_entries=2)
                self.assertEqual(names(listing), first)
                self.assertEqual(listing.members, THE_THREE[:2])
                self.assertEqual(listing.not_read, "holds more than 2 members, so only the first 2 were looked at")
                whole = self.read(name, max_entries=len(self.read(name).entries))
                self.assertIsNone(whole.not_read)

    def test_the_bound_on_members_holds_by_default_at_five_thousand(self):
        said = "holds more than 5000 members, so only the first 5000 were looked at"
        many = rar_5(*(file_5(f"notes/{index}.md", b"x") for index in range(5_003)), END_5)
        started = time.perf_counter()
        listing = of_bytes(many)
        self.assertLess(time.perf_counter() - started, support.time_limit(2))
        self.assertEqual((len(listing.entries), len(listing.members), listing.not_read), (5_000, 40, said))
        many = seven_z([packed_as([(COPY, b"")], [b"x"] * 5_003)],
                       [(f"notes/{index}.md", "file", A_FILE) for index in range(5_003)])
        started = time.perf_counter()
        listing = of_bytes(many)
        self.assertLess(time.perf_counter() - started, support.time_limit(2))
        self.assertEqual((len(listing.entries), len(listing.members), listing.not_read), (5_000, 40, said))
        self.assertEqual(listing.members[39], ("notes/39.md", b"x"))

    def test_no_more_of_a_member_is_handed_back_than_max_member_bytes(self):
        for name in ("tar_lzma1.7z", "tar_deflate.7z", "tar_bzip2.7z", "tar_store.7z", "hand_solid.7z",
                     "hand_no_end_mark.7z", "rar_stored.rar", "hand_rar4.rar"):
            with self.subTest(archive=name):
                listing = self.read(name, lambda low: low in ("notes/readme.md", "run.sh"), max_member_bytes=10)
                self.assertEqual(listing.members, [("notes/readme.md", README[:10]), ("run.sh", RUN[:10])])
                self.assertEqual(listing.contents_not_read, 0)
                nothing = self.read(name, max_member_bytes=0)
                self.assertEqual((nothing.members, nothing.contents_not_read), ([], self.read(name).contents_not_read))

    def test_no_more_members_are_handed_back_than_max_members_read(self):
        for name in ("tar_lzma1.7z", "tar_store.7z", "hand_solid.7z", "rar_stored.rar"):
            with self.subTest(archive=name):
                listing = self.read(name, max_members_read=2)
                self.assertEqual(listing.members, THE_THREE[:2])
                # The third could have been read: it is not one of those that could not be.
                self.assertEqual((listing.contents_not_read, listing.not_read), (0, None))
                self.assertEqual(len(listing.entries), 4 if name != "hand_solid.7z" else 5)
                self.assertEqual(self.read(name, max_members_read=0).members, [])
        # A member that cannot be read is counted whether or not enough were handed back.
        self.assertEqual(self.read("hand_rar4.rar", max_members_read=1).contents_not_read, 2)
        self.assertEqual(self.read("tar_ppmd.7z", max_members_read=0).contents_not_read, 3)

    def test_no_more_is_unpacked_to_reach_a_member_than_max_unpacked_bytes(self):
        # Four megabytes of zeros and a small member after them, packed as one stream of 800 bytes.
        self.assertLess(len(stored("hand_large_first.7z")), 1000)
        listing = self.read("hand_large_first.7z")
        self.assertEqual([(entry.name, entry.size) for entry in listing.entries],
                         [("big.bin", 4 * 1024 * 1024), ("notes/readme.md", 54)])
        self.assertEqual((listing.members, listing.contents_not_read, listing.not_read),
                         ([("notes/readme.md", README)], 0, None))
        bounded = self.within(5, 8, lambda: self.read("hand_large_first.7z", max_unpacked_bytes=1024 * 1024))
        self.assertEqual(names(bounded), ["big.bin", "notes/readme.md"])
        self.assertEqual((bounded.members, bounded.contents_not_read), ([], 1))
        self.assertEqual(bounded.not_read, "unpacks to more than 1048576 bytes before the members wanted of it "
                                           "are reached, so some of them were not read")
        # The large member itself is handed back to its own bound, and that much is all that is unpacked.
        start = self.within(5, 8, lambda: self.read("hand_large_first.7z", lambda name: name == "big.bin",
                                                    max_member_bytes=1000, max_unpacked_bytes=1000))
        self.assertEqual((start.members, start.contents_not_read, start.not_read),
                         ([("big.bin", bytes(1000))], 0, None))

    def test_the_sizes_a_7z_archive_claims_are_not_believed(self):
        one = [("notes/readme.md", "file", A_FILE)]
        huge = 1 << 60
        cases = {
            "a member of a size that is not there, copied": seven_z(
                [packed_as([(COPY, b"")], [README], size=huge, packed_size=huge, member_sizes=[huge])], one),
            "a member of a size that is not there, packed": seven_z(
                [packed_as([(LZMA2, LZMA2_64K)], [README], lzma2, size=huge, member_sizes=[huge])], one),
            "a second member far behind the first": seven_z(
                [packed_as([(LZMA2, LZMA2_64K)], [README, RUN], lzma2, size=huge, member_sizes=[huge - 50, 50])],
                [("big.bin", "file", A_FILE), ("run.sh", "file", A_FILE)]),
        }
        for what, data in cases.items():
            with self.subTest(what=what):
                listing = self.within(5, 8, lambda: of_bytes(data, max_unpacked_bytes=1024 * 1024))
                self.assertEqual([entry.size for entry in listing.entries],
                                 [huge - 50, 50] if what.startswith("a second") else [huge])
                self.assertEqual((listing.members, listing.contents_not_read), ([], 1))
        counted = {
            "more members than it names": (
                seven_z([packed_as([(COPY, b"")], [README])], one, count=huge),
                "starts as a 7z archive and cannot be read as one (its list of members ends early)"),
            "more packed parts than are read": (
                seven_z([], [], header=b"\x01\x04\x06\x00" + number(huge) + b"\x00\x00\x00"),
                f"holds {huge} packed parts, more than the 20000 this check reads, so it was not read"),
            "more folders than are read": (
                seven_z([], [], header=b"\x01\x04\x07\x0b" + number(huge) + b"\x00" + bytes(64)),
                f"holds {huge} packed parts, more than the 20000 this check reads, so it was not read"),
            "more members in a folder than are read": (
                seven_z([], [], header=(b"\x01\x04\x07\x0b\x01\x00\x01\x01\x00\x0c\x40\x00\x08\x0d" + number(huge)
                                        + b"\x09" + bytes(64))),
                f"holds {huge} members with contents, more than the 100000 this check reads, so it was not read"),
            "a list of members larger than the file": (
                seven_z([], [], header=b"\x01\x00", header_size=1 << 40),
                f"keeps a list of members of {1 << 40} bytes, more than the 16777216 this check reads, so it was "
                "not read"),
        }
        for what, (data, said) in counted.items():
            with self.subTest(what=what):
                listing = self.within(5, 8, lambda: of_bytes(data))
                self.assertEqual((listing.entries, listing.members), ([], []))
                self.assertEqual(listing.not_read, said)

    def test_a_7z_archive_of_more_parts_than_are_read_is_said_to_be_one(self):
        # bsdtar packs each member by itself: 1001 members are 1001 packed parts, one more than are read when
        # 250 members are looked at. 7-Zip packs members together, and then the bound is on the members.
        members = [(f"notes/{index}.md", "file", A_FILE) for index in range(1_001)]
        apart = seven_z([packed_as([(COPY, b"")], [b"x"]) for _ in members], members)
        listing = of_bytes(apart, max_entries=250)
        self.assertEqual((listing.entries, listing.members), ([], []))
        self.assertEqual(listing.not_read, "holds 1001 packed parts, more than the 1000 this check reads, so it was "
                                           "not read")
        together = seven_z([packed_as([(COPY, b"")], [b"x"] * 1_001)], members)
        listing = of_bytes(together, max_entries=250)
        self.assertEqual((len(listing.entries), len(listing.members)), (250, 40))
        self.assertEqual(listing.not_read, "holds more than 250 members, so only the first 250 were looked at")
        listing = of_bytes(apart, max_entries=251)  # four parts for each member looked at: 1004
        self.assertEqual((len(listing.entries), len(listing.members)), (251, 40))

    def test_an_lzma_stream_is_given_no_larger_a_dictionary_than_may_be_unpacked(self):
        # The archive names the dictionary's size, up to four gigabytes, and the library takes that much memory
        # for it. No match in the bytes that will be unpacked reaches further back than there are bytes.
        one = [("notes/readme.md", "file", A_FILE)]
        four_gigabytes = b"\x5d\xff\xff\xff\xff"
        made = []
        real = lzma.LZMADecompressor

        def watched(*positional, **named):
            made.append(named["filters"][-1]["dict_size"])
            return real(*positional, **named)

        with mock.patch.object(other_archives.lzma, "LZMADecompressor", watched):
            honest = seven_z([packed_as([(LZMA, four_gigabytes)], [README], lzma1)], one)
            self.assertEqual(of_bytes(honest).members, [("notes/readme.md", README)])
            self.assertEqual(made, [4096])
            claiming = seven_z([packed_as([(LZMA, four_gigabytes)], [README], lzma1, size=1 << 60,
                                          member_sizes=[1 << 60])], one)
            listing = of_bytes(claiming, max_unpacked_bytes=1024 * 1024)
            self.assertEqual((listing.members, listing.contents_not_read), ([], 1))
            self.assertEqual(made, [4096, 1024 * 1024])
            del made[:]
            of_bytes(stored("hand_large_first.7z"))  # a dictionary of 64 KiB, and four megabytes to unpack
            self.assertEqual(made, [64 * 1024])
            # What repeats 40000 bytes back is unpacked right with a dictionary of the 45000 bytes asked for.
            block = random.Random(5).randbytes(40_000)
            for coder, pack in (((LZMA, LZMA_64K), lzma1), ((LZMA2, LZMA2_64K), lzma2)):
                del made[:]
                twice = seven_z([packed_as([coder], [block + block], pack)], one)
                self.assertLess(len(twice), 45_000)
                listing = of_bytes(twice, max_member_bytes=45_000, max_unpacked_bytes=45_000)
                self.assertEqual(listing.members, [("notes/readme.md", (block + block)[:45_000])])
                self.assertEqual(made, [45_000])

    def test_the_sizes_a_rar_archive_claims_are_not_believed(self):
        huge = 1 << 60
        cut = "ends before its last member does (the file is cut short), so only what comes before was looked at"
        cases = {
            "rar 5": rar_5(file_5("notes/readme.md", README, unpacked=huge, data_size=huge), file_5("run.sh", RUN)),
            "rar 4": rar_4(file_4("notes\\readme.md", README, unpacked=huge, packed=huge, flags=0x100),
                           file_4("run.sh", RUN)),
        }
        for what, data in cases.items():
            with self.subTest(what=what):
                listing = self.within(5, 8, lambda: of_bytes(data))
                self.assertEqual([(entry.name, entry.size) for entry in listing.entries], [("notes/readme.md", huge)])
                self.assertEqual((listing.members, listing.contents_not_read, listing.not_read), ([], 1, cut))
        # A member that says it unpacks to less than is stored is read no further than it says.
        short = rar_5(file_5("notes/readme.md", README, unpacked=7), END_5)
        self.assertEqual(self.read("short.rar", data=short).members, [("notes/readme.md", README[:7])])
        short = rar_4(file_4("notes\\readme.md", README, unpacked=7), END_4)
        self.assertEqual(self.read("short.rar", data=short).members, [("notes/readme.md", README[:7])])

    def test_no_more_bytes_of_headers_are_read_than_max_header_bytes(self):
        listing = self.read("tar_store.7z", max_header_bytes=100)
        self.assertEqual((listing.entries, listing.members), ([], []))
        self.assertRegex(listing.not_read, r"\Akeeps a list of members of \d+ bytes, more than the 100 this check "
                                           r"reads, so it was not read\Z")
        listing = self.read("hand_packed_header.7z", max_header_bytes=100)
        self.assertEqual((listing.entries, listing.members), ([], []))
        self.assertRegex(listing.not_read, r"\Akeeps a list of members that unpacks to \d+ bytes, more than the 100 "
                                           r"this check reads, so it was not read\Z")
        for name in ("rar_stored.rar", "hand_rar4.rar"):
            with self.subTest(archive=name):
                listing = self.read(name, max_header_bytes=110)
                self.assertEqual(names(listing), ["notes/readme.md", "run.sh"])
                self.assertEqual(listing.not_read, "holds more than 110 bytes of headers, so only the members before "
                                                   "that were looked at")

    def test_a_list_of_members_kept_within_itself_is_unpacked_a_few_times_and_no_more(self):
        folder = packed_as([(COPY, b"")], [README])
        files = [("notes/readme.md", "file", A_FILE)]
        for wraps in (1, 3):
            with self.subTest(wraps=wraps):
                listing = self.read("wrapped.7z", data=seven_z([folder], files, wraps=wraps))
                self.assertEqual((listing.members, listing.not_read), ([("notes/readme.md", README)], None))
        listing = self.read("wrapped.7z", data=seven_z([folder], files, wraps=4))
        self.assertEqual((listing.entries, listing.members), ([], []))
        self.assertEqual(listing.not_read, "starts as a 7z archive and cannot be read as one (its list of members is "
                                           "not written as the format says)")

    def test_names_packed_in_unicode_are_unpacked_to_a_bound(self):
        # RAR 3 and 4 pack a name in Unicode against its plain form, and it is unpacked a byte at a time: of
        # 10000 bytes of such names at the least, and of a hundred bytes for each member that is looked at.
        shown = "notes/" + "\u0437" * 60 + ".md"
        units = shown.replace("/", "\\").encode("utf-16-le")  # each character written with both its bytes
        packed = b"\x00" + b"".join(b"\xaa" + units[at:at + 8] for at in range(0, len(units), 8))
        raw = shown.replace("/", "\\").encode("ascii", "replace") + b"\x00" + packed
        archive = rar_4(*[file_4(raw, b"x", flags=0x200) for _ in range(60)], END_4)
        self.assertGreater(60 * len(raw), 10_000)
        listing = self.read("names.rar", data=archive, max_entries=100)
        self.assertEqual(len(listing.entries), 60)
        self.assertEqual(listing.entries[0].name, shown)
        self.assertEqual(listing.entries[59].name, "notes/" + "?" * 60 + ".md")
        self.assertEqual([entry.name == shown for entry in listing.entries].count(True), 10_000 // len(raw) + 1)
        self.assertEqual(listing.not_read, "keeps more than 10000 bytes of names in Unicode, so the names after those "
                                           "are given in the plain form the archive also keeps")
        self.assertIsNone(self.read("names.rar", data=archive, max_entries=200).not_read)

    def test_blocks_without_end_are_read_to_a_bound(self):
        comments = [file_5("CMT", b"a note", kind=3)] * 100
        listing = self.read("blocks.rar", data=rar_5(*comments, file_5("notes/readme.md", README), END_5),
                            max_entries=10)
        self.assertEqual((listing.entries, listing.members), ([], []))
        self.assertEqual(listing.not_read, "holds more than 56 blocks, so only those were looked at")
        comments = [file_4("CMT", b"a note", kind=0x7A)] * 100
        listing = self.read("blocks.rar", data=rar_4(*comments, file_4("notes\\readme.md", README), END_4),
                            max_entries=10)
        self.assertEqual((listing.entries, listing.members), ([], []))
        self.assertEqual(listing.not_read, "holds more than 56 blocks, so only those were looked at")

    def test_two_reasons_are_both_said(self):
        data = stored("rar_volume_second.rar")
        listing = self.read("volume.rar", data=data, max_entries=1)
        self.assertEqual(names(listing), ["long.md"])
        self.assertEqual(listing.not_read,
                         "is one volume of an archive in several, so only what this volume's headers say was looked "
                         "at; it also holds more than 1 members, so only the first 1 were looked at")


ARCHIVES = {
    "tar_store.7z": (  # 459 bytes
        "N3q8ryccAANvd2+1qgAAAAAAAAABAQAAAAAAAI6gf/QjIE5vdGVzCgpSZWFkIHRoaXMgZmlyc3QuIEl0IHNheXMgd2hhdCB0aGUg"
        "dG9vbCBkb2VzLgojIS9iaW4vc2gKZWNobyAicnVuIHRoZSB0b29sIgpweXRob24gdG9vbC5weSAiJEAiCmltcG9ydCBzeXMKCgpk"
        "ZWYgbWFpbigpOgogICAgcHJpbnQoInRvb2wiLCBzeXMuYXJndlsxOl0pCgoKbWFpbigpCgEEBgADCTYyQgAHCwMAAQEAAQEAAQEA"
        "DDYyQgAICgEehTLrrwLJxuK9TTsAAAUEDgEQEUsAbgBvAHQAZQBzAC8AcgBlAGEAZABtAGUALgBtAGQAAAByAHUAbgAuAHMAaAAA"
        "AHQAbwBvAGwALgBwAHkAAABuAG8AdABlAHMAAAAUIgEAcJVm4DST3QGj0GbgNJPdAaPQZuA0k90BcJVm4DST3QESIgEAcJVm4DST"
        "3QFwlWbgNJPdAaPQZuA0k90BvUZm4DST3QETIgEAcJVm4DST3QGj0GbgNJPdAaPQZuA0k90Bl22f4DST3QEVEgEAIIC2gSCAtoEg"
        "gLaBEID/QQAA"),
    "tar_lzma1.7z": (  # 381 bytes
        "N3q8ryccAANDPuTIOgEAAAAAAAAjAAAAAAAAAPKOYAUAEYgGSIIBw39DfNW7750RDcX0ATHab6mUu3koMhf1wW9S+f9/dLdBZKf+"
        "wlbt66lCM/u7KhLFHPMclQGJTCGyBFz1Bh89TkAy+gWBLcM6zVtI1L4nzQ+BvTqNVkPV+2C6ksHyPtEiS14OCCaTueB3BbgKD12Z"
        "K4hGLxNyhc/dB6g24aZi8X7DKKngqzrwF/BMe/+5cYAAAACBMweuD9UwKerWbCkfSCtBMmjGwEzTRxY9yIEjR7osQtjDt/uU61EI"
        "8uxFl72iif8qAxE2dsKlTdL6M9/TkbCeDqm2Kz7Eqt4WyQ1o5kmzrIvQSO8UMFdvrEMlZB8Ogne4nHk9DCjZx4a/xlOZP5iI5Yw7"
        "EuII2Z5dE7kuf6uJvyow50pImJEeSnRvqDFocSYClPVX0/dORFBHJiH/64jgABcGgJcBCYCjAAcLAQABIwMBAQVdAACAAAyBBgoB"
        "0gHKNgAA"),
    "tar_lzma2.7z": (  # 378 bytes
        "N3q8ryccAAMEk5B4PQEAAAAAAAAdAAAAAAAAAGH3qLrgAKkAkV0AEYgGSIIBw39DfNW7750RDcX0ATHab6mUu3koMhf1wW9S+f9/"
        "dLdBZKf+wlbt66lCM/u7KhLFHPMclQGJTCGyBFz1Bh89TkAy+gWBLcM6zVtI1L4nzQ+BvTqNVkPV+2C6ksHyPtEiS14OCCaTueB3"
        "BbgKD12ZK4hGLxNyhc/dB6g24aZi8X7DKKngqzrvxwZlAADgAP8AnF0AAIEzB64P1TA1Q1ZsKR9IHZj0bXGce/dodb+Jc/NnlYJv"
        "gekbuYmm+XdIntqlWBKQsBw5nRLyJHDuQqn05ifcMAcSYTowTpPLQaYTs9IPUwLq1+Vhr1oJFfiDl46lwNE1JZqrtAFFg7Ve2BXa"
        "UcFjL1+ZEJaoVW3FLfts3qNCZivKYoybM3UegfQT58b3gB2WCAj630VMI4hAAAAAABcGgJkBCYCkAAcLAQABISEBFgyBAAoB15tM"
        "VAAA"),
    "tar_deflate.7z": (  # 365 bytes
        "N3q8ryccAAOpw8ojKgEAAAAAAAAjAAAAAAAAALgbSe89jbEOwjAMRHd/hUkZWgmlYu3EytKBFTEE6pJINI5iA8rfE4rEbad7d9fg"
        "yEoCcCI3ofogOIcsavGoKK4Ivr3TGhAq8wMnJrHQbPpriL14oJtnNPkZ/4iBVNRzXI1NBc32YCAsiXNdLPUKJppxcSG23QBYlXKI"
        "2pq1vfsy1uX767wfLl2lfyR8AAAAgTMHrg/VL9p/VmwpH0dLvzZll/+arLEtTBOME4wNDXs9Wy5rcyDX0eRzj40CKxVXUEAa4bDC"
        "lcTtgyev+r9rRyTz6N7tW7OO7UTdyut9Y0o+i3amzVG/zcwLgF73j9zXU+TEvRAN5wulQAFmLHZkG3Q1tTJAKRH0gTB6NQzQIe9W"
        "KOoggQ+fqv4KfgLnACFjJGrHJ5EPCeGXTd/88sAAFwaAiQEJgKEABwsBAAEjAwEBBV0AAIAADIEACgF4BWZpAAA="),
    "tar_bzip2.7z": (  # 402 bytes
        "N3q8ryccAAOJ2dNSTwEAAAAAAAAjAAAAAAAAADXZyRJCWmg2MUFZJlNZpYsEYwAAFd+AQBB8ZaAQQCEQCj/n36AgAJSGqntTNI2k"
        "mQbUekyPUPU8UImSMamTQAABoAoGMQPS5IZmQrQX3Knbt17CkYbbgSmXm8RtmCdphpGFuYq+Dd9NY4jGsecx21y2ZLBxiV0eu17a"
        "JY+E1YPE2y4vANKWWQDMrgCQC1dKQfmaOlSCyJWffoQqTpRQ0MEGiv4pVmJfi7kinChIUsWCMYAAAIEzB64P1TCsZJck0/6yl3rO"
        "sEPQbnQYH5QtL3NDfeTlfONfP6cUwThN6jO5gswy+XxEjFr4NPsjaYJCHxZczJeJufi/pBmSNQ1pAj8x9LedAs0IRDhQuZw4vflL"
        "N8lxDWhf8EbamFcMmmA7f68ED4oreY9fXO427n0DP7BwSW4nsM7xNtmCHTHFVlsq9bxQvY/uAIM9GMbP6Ly//eVgABcGgK4BCYCh"
        "AAcLAQABIwMBAQVdAACAAAyBAAoBvDcnYwAA"),
    "tar_ppmd.7z": (  # 356 bytes
        "N3q8ryccAANPIE7JIgEAAAAAAAAiAAAAAAAAANQ+pmQAIvy4RFff8ypR4u9hiAyl7WiwD4vruHaRGmZx4RUad23tidiq8MMdKt7e"
        "+2b1ssLwxwhGzAG22mexisf3oiMmCiKo2BM116hxQil4DcCOTGJIzPRqcAUMxBcqYFee03vpJKdOW16K6b/hQujgORfDJ8BFUpz6"
        "jD49WVnYAAAAgTMHrg/VBhq5QhX2s4nFKixuo5tn1mOwiNMfFheQh4PvTvTTQAzgZGKZzdSRB6/NqWZx96t6zhbnfRMQKObM0zRx"
        "t/A7WeeqOPyy7eMlPxG2xFXrF38ww2qDcKHtHnozTsKFhHPBYq0oJz85q4YSyGNERaVYt/Gtu58Mrkrcg8aPS/Pm9uOTiPJyEjGg"
        "FEOA+j2fIvB59ddgzbTAwFn/5TBAABcGfQEJgKUABwsBAAEjAwEBBV0AAIAADIEFCgFrQ+YnAAA="),
    "tar_links.7z": (  # 324 bytes
        "N3q8ryccAAPWQyExCAEAAAAAAAAcAAAAAAAAAMXPgqngAGcAZF0AEYgGSIIBw39DfNW7750RDcX0ATHab6mUu3kkyDHiool9KZsn"
        "byymnJHUrU6mrW3DKVajYXp+tbzLl0Q1Sdh/Ddi93GPy4K2DCSUC+6P2RD4pR5W6JTc1ScDDZfc857ktMQCVAADgAOAAlF0AAIEz"
        "B64P1Cq6/UDAkNL/dKH4cYX2vpCXcGva3AfNspFl3Kfn2zukFugp+fAgEfXYa68Mz97qL3dWit2kvadoxkeVl1gU6VgM3r/PCVli"
        "PQpSyxemmQldDfyFkfFt9P8ZaMLDDG4PgYpaHIEborBE1NeohZAk55Xses++GkHPMvajpajtomcMkYO99Hbmojc7mgAAAAAXBmwB"
        "CYCcAAcLAQABISEBFgyA4QoBjxSGdwAA"),
    "tar_empty.7z": (  # 32 bytes
        "N3q8ryccAAONm9UPAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
    "hand_solid.7z": (  # 366 bytes
        "N3q8ryccAARWM0IDmQAAAAAAAAC1AAAAAAAAAPypwCngAKkAkV0AEYgGSIIBw39DfNW7750RDcX0ATHab6mUu3koMhf1wW9S+f9/"
        "dLdBZKf+wlbt66lCM/u7KhLFHPMclQGJTCGyBFz1Bh89TkAy+gWBLcM6zVtI1L4nzQ+BvTqNVkPV+2C6ksHyPtEiS14OCCaTueB3"
        "BbgKD12ZK4hGLxNyhc/dB6g24aZi8X7DKKngqzrvxwZlAAABBAYAAQmAmQAHCwEAASEhAQgMgKoKAQPLyAwACA0DCTYyCgEehTLr"
        "rwLJxuK9TTsAAAUFDgEYDwGAEV8AbgBvAHQAZQBzAC8AcgBlAGEAZABtAGUALgBtAGQAAAByAHUAbgAuAHMAaAAAAHQAbwBvAGwA"
        "LgBwAHkAAABlAG0AcAB0AHkALgB0AHgAdAAAAG4AbwB0AGUAcwAAABUWAQAggKSBIICkgSCApIEggKSBEIDtQQAA"),
    "hand_copied.7z": (  # 381 bytes
        "N3q8ryccAAQzURlDqgAAAAAAAACzAAAAAAAAAMnicA4jIE5vdGVzCgpSZWFkIHRoaXMgZmlyc3QuIEl0IHNheXMgd2hhdCB0aGUg"
        "dG9vbCBkb2VzLgojIS9iaW4vc2gKZWNobyAicnVuIHRoZSB0b29sIgpweXRob24gdG9vbC5weSAiJEAiCmltcG9ydCBzeXMKCgpk"
        "ZWYgbWFpbigpOgogICAgcHJpbnQoInRvb2wiLCBzeXMuYXJndlsxOl0pCgoKbWFpbigpCgEEBgABCYCqAAcLAQABAQAMgKoKAQPL"
        "yAwACA0DCTYyCgEehTLrrwLJxuK9TTsAAAUFDgEYDwGAEV8AbgBvAHQAZQBzAC8AcgBlAGEAZABtAGUALgBtAGQAAAByAHUAbgAu"
        "AHMAaAAAAHQAbwBvAGwALgBwAHkAAABlAG0AcAB0AHkALgB0AHgAdAAAAG4AbwB0AGUAcwAAABUWAQAggKSBIICkgSCApIEggKSB"
        "EIDtQQAA"),
    "hand_packed_header.7z": (  # 382 bytes
        "N3q8ryccAAQ/WsmNOwEAAAAAAAAjAAAAAAAAAKjZW6EjIE5vdGVzCgpSZWFkIHRoaXMgZmlyc3QuIEl0IHNheXMgd2hhdCB0aGUg"
        "dG9vbCBkb2VzLgojIS9iaW4vc2gKZWNobyAicnVuIHRoZSB0b29sIgpweXRob24gdG9vbC5weSAiJEAiCmltcG9ydCBzeXMKCgpk"
        "ZWYgbWFpbigpOgogICAgcHJpbnQoInRvb2wiLCBzeXMuYXJndlsxOl0pCgoKbWFpbigpCgAAgTMHrg/VMJWzlyTT/rnE43KmvURi"
        "6ZGDPwyANx+vuwu9zUqDuFGKQ5Oem+Nu0aX/FhKVzgT4FRAwZvOAPGzVRP6PTn/zx/niTZn84S0JCfqfBfXFZvOeycjW4GnNu1FA"
        "eG85Ggjav8XXD+wzN0TkRMl/Rpd2yiH78k6rr9YXex4mf8zDIg68u9b//0DWAAAXBoCqAQmAkQAHCwEAASMDAQEFXQAAAQAMgLMK"
        "AcnicA4AAA=="),
    "hand_no_end_mark.7z": (  # 275 bytes
        "N3q8ryccAASD3uvA0wAAAAAAAAAgAAAAAAAAAMR4HBcAEYgGSIIBw39CatjDP42QND9Uy0FiANRjmn/v0zbthJPwEDaMX2UuohVJ"
        "7h3BusBmkmbAy4rp+KsoF5xkcmpMsAT94IjFRap0PMQNTcGhsKP4tm74B/eS+HzbW0z9vG8zFEDG6AAAgTMHrg/T0Gg9QLuUR8/Z"
        "OTKx9924S52B+TtIOcVfQHEtUU5NkYKndsH9CxXCyIgwINqFASc92qNNaNofrcuKEyzB9M9WPH49tw6wB61j13BmiYZHQcr0gOjA"
        "ZNKV5ADpZnH4CxfnAAFGLIAAFwZlAQluAAcLAQABIwMBAQVdAAABAAxyCgGribAjAAA="),
    "hand_x86_filter.7z": (  # 430 bytes
        "N3q8ryccAATiXJqzzwAAAAAAAAC/AAAAAAAAAKjab8bgAHUAVV0AEYgGSIIBw39DfNW7750RDcX0ATHab6mUu3koMhf1wW9S+f9/"
        "dLdBZKf+wlbt66lCM/u7KhLI7FAriCCA9eyQxcI7Z95hcm7sYq+y1UZYS02RySThOgAAEYhCRj30FjRzCg2kNp3mcgi9Uvzr+oZf"
        "gbKkNMS7c/uM19JUbX2M76r0i4iLyR+6VfrkspNGK2HrbViA9KFzCiFWokCyg6tKP8rPy2PB6Ja2mXXGfKtvEkqyDopzSwXjJvxv"
        "nniJRlCm2ulcx4xdzAABBAYAAgldcgAHCwIAAiEhAQgEAwMBAwEAAiMDAQEFXQAAAQAEAwMBAwEADHZ2dHQKAcjpHdQY00lxAAgN"
        "AgIJNjIKAR6FMuuFXbkKrwLJxuK9TTsAAAUEEU8AbgBvAHQAZQBzAC8AcgBlAGEAZABtAGUALgBtAGQAAABsAGkAYgAuAGIAaQBu"
        "AAAAcgB1AG4ALgBzAGgAAAB0AG8AbwBsAC4AcAB5AAAAFRIBACCApIEggKSBIICkgSCApIEAAA=="),
    "hand_names_encrypted.7z": (  # 319 bytes
        "N3q8ryccAAT0PJnp6gAAAAAAAAA1AAAAAAAAANnbFB8jIE5vdGVzCgpSZWFkIHRoaXMgZmlyc3QuIEl0IHNheXMgd2hhdCB0aGUg"
        "dG9vbCBkb2VzLgojIS9iaW4vc2gKZWNobyAicnVuIHRoZSB0b29sIgpweXRob24gdG9vbC5weSAiJEAiCmltcG9ydCBzeXMKCgpk"
        "ZWYgbWFpbigpOgogICAgcHJpbnQoInRvb2wiLCBzeXMuYXJndlsxOl0pCgoKbWFpbigpCgswVXqfxOkOM1h9osfsETZbgKXK7xQ5"
        "XoOozfIXPGGGq9D1Gj9kia7T+B1CZ4yx1vsgRWqPtNn+I0htkrfcASYXBoCqAQlAAAcLAQACJAbxBwEKUwcBAgMEBQYHCCMDAQEF"
        "XQAAAQABAAxAgLMKAcnicA4AAA=="),
    "hand_member_encrypted.7z": (  # 259 bytes
        "N3q8ryccAARN7QhkZgAAAAAAAAB9AAAAAAAAADKvyv0jIE5vdGVzCgpSZWFkIHRoaXMgZmlyc3QuIEl0IHNheXMgd2hhdCB0aGUg"
        "dG9vbCBkb2VzLgoLMFV6n8TpDjNYfaLH7BE2W4Clyu8UOV6DqM3yFzxhhqvQ9Ro/ZImu0/gdQmeMsdYBBAYAAgk2MAAHCwIAAQEA"
        "ASQG8QcBClMHAQIDBAUGBwgMNigKAR6FMuuxPezpAAgNAQEJAAAFAhE1AG4AbwB0AGUAcwAvAHIAZQBhAGQAbQBlAC4AbQBkAAAA"
        "cwBlAGMAcgBlAHQALgBtAGQAAAAVCgEAIICkgSCApIEAAA=="),
    "hand_large_first.7z": (  # 891 bytes
        "N3q8ryccAARLDULE5gIAAAAAAAB1AAAAAAAAAKolvif//xEBbF0AAG/9//+jt/9HPkgVcjlhUbiSKOajhgf57uQegtMvxTo8AUux"
        "fsmKik0vow3Zf6bjjCMRU+BZGMV1iuJ3+LaUfwxqwN50SWTi6VxTsgTY90QMq18NbUbp5cN2iLeWV6y2TeFpHW/7S4gQbELLiD9c"
        "AI/QTq8mKJRxHz2PJOFwnqcjX+woy4XRlZiKfiqR8id19xnABphNmP3Yr9WQD8QlU/j1kTYxBaWw7m/BcE1HDNGREaqtYB26zrEn"
        "GFxZhulmUli+6XasWeTlWwUI+cfarfz7Uit0zR5bIEL53VM9+ClkCTuAyyps37U78MS9Ll+qDz5LZkKQEw7/EJP4cXhZ+AvN/5Uo"
        "Rg+p/Hze+5owLlbAj4Xzg4HAZcQlU/j1kTYxBaWw7m/BcE1HDNGREaqtYB26zrEnGFxZhulmUli+6XasWeTlWwUI+cfarfz7Uit0"
        "zR5bIEL53VM9+ClkCTuAyyps37U78MS8SCfmWJ//EAErAOxzU6f9vq58MRqft40xbnCepyNf7CjLhdGVmIp+KpHyJ3X3GcAGmE2Y"
        "/div1ZAPxCVT+PWRNjEFpbDub8FwTUcM0ZERqq1gHbrOsScYXFmG6WZSWL7pdqxZ5OVbBQj5x9qt/PtSK3TNHlsgQvndUz34KWQJ"
        "O4DLKmzftTvwxL0uX6oPPktmQpATDv8Qk/hxeFn4C83/lShGD6n8fN77mjAuVsCPhfODgcBlxCVT+PWRNjEFpbDub8FwTUcM0ZER"
        "qq1gHbrOsScYXFmG6WZSWL7pdqxZ5OVbBQj5x9qt/PtSK3TNHlsgQvndUz34KWQJO4DLKmzftTvwxL0uX6oPPktmQpATDv8Qk/hx"
        "eFn4C83/lShGD6n8fN77mjAuVsCPhfODgcBlxCVRDz+ygAISADsAQeqsJd8guYZTFC2zcUOamSh6VnGxtY/m/RXpwgB7q7yGjcPj"
        "5NquYjbN0Ttk5+BCIXxJ4XgLhuQUogAAAQQGAAEJguYABwsBAAEhIQEIDOA2AEAKAU/AEmQACA0CCeAAAEAKAWpARxEehTLrAAAF"
        "AhExAGIAaQBnAC4AYgBpAG4AAABuAG8AdABlAHMALwByAGUAYQBkAG0AZQAuAG0AZAAAABUKAQAggKSBIICkgQAA"),
    "rar_stored.rar": (  # 360 bytes
        "UmFyIRoHAQAzkrXlCgEFBgAFAQGAgADWQoxXKwIDC7YABLYAIB6FMuuAAAAPbm90ZXMvcmVhZG1lLm1kCgMCcJVm4DST3QEjIE5v"
        "dGVzCgpSZWFkIHRoaXMgZmlyc3QuIEl0IHNheXMgd2hhdCB0aGUgdG9vbCBkb2VzLgqN0AlcIgIDC7IABLIAIK8CycaAAAAGcnVu"
        "LnNoCgMCo9Bm4DST3QEjIS9iaW4vc2gKZWNobyAicnVuIHRoZSB0b29sIgpweXRob24gdG9vbC5weSAiJEAiCuhjsbYjAgMLwgAE"
        "wgAg4r1NO4AAAAd0b29sLnB5CgMCo9Bm4DST3QFpbXBvcnQgc3lzCgoKZGVmIG1haW4oKToKICAgIHByaW50KCJ0b29sIiwgc3lz"
        "LmFyZ3ZbMTpdKQoKCm1haW4oKQq80rtSGwIDCwABABCAAAAFbm90ZXMKAwJwlWbgNJPdAR13VlEDBQQA"),
    "rar_packed.rar": (  # 238 bytes
        "UmFyIRoHAQDz4YLrCwEFBwAGAQGAgIAAZcWoUikCAwvHAAS4BSCfDioxgAUADWRvY3MvZ3VpZGUubWQKAwKj0GbgNJPdAcbYRDVT"
        "Mz+ULvgUwFQfuuAcS0ysSukqtlVP/FhSgRr7TfxV7p4T+acTVRMRYbYkIc1+axh0/Wg7kXwzzk61QmeGFT3NOufGjdAJXCICAwuy"
        "AASyACCvAsnGgAAABnJ1bi5zaAoDAqPQZuA0k90BIyEvYmluL3NoCmVjaG8gInJ1biB0aGUgdG9vbCIKcHl0aG9uIHRvb2wucHkg"
        "IiRAIgodd1ZRAwUEAA=="),
    "rar_locked.rar": (  # 545 bytes
        "UmFyIRoHAQAzkrXlCgEFBgAFAQGAgACd9csjXAIDPMAABLYAIIzGC7uAAAAPbm90ZXMvcmVhZG1lLm1kMAEAAw+UBgKSEhV+4fOq"
        "+Yi+dTMG5IIUk93E6+/Qaqqh6BSe2EmAhhpzlYSjeQCxAgoDAnCVZuA0k90BGimP2q91gWQuAVvlGPnsmWNElEpGPGN9imkkKn/Y"
        "6eaiAHP8k9bh/DwfCY3lFd2n2bf1yi5ymdkqM3LjMPE5SIo3betTAgM8wAAEsgAgbwANqoAAAAZydW4uc2gwAQADD5QGApISFX7h"
        "86r5iL51MwZTH1pS6VeNEoJ3HcVfTR7JSYCGGnOVhKN5ALECCgMCo9Bm4DST3QEWczvbhFvL9Ie34SmxWzLTlExiWV+tDWtsCR5w"
        "YgC0K0uPPnplSDxqTo40JvfxZ/1oPtM6cpXCLRMVVRmwRR81T2+4Q1QCAzzQAATCACAkKbLegAAAB3Rvb2wucHkwAQADD5QGApIS"
        "FX7h86r5iL51MwbyBmVKIO7VtaBTbkkZQT7lSYCGGnOVhKN5ALECCgMCo9Bm4DST3QEsbOL1Dj4XG8mcRAWO9FYpTeVCYlG5rz23"
        "WzG5/NUXfqM2i9mDNOVgw7B4Zpt6r9w/uJnuWRTtQNJdwXXWVmTR8gUbvimlg2C/A6fAVSWnr7zSu1IbAgMLAAEAEIAAAAVub3Rl"
        "cwoDAnCVZuA0k90BHXdWUQMFBAA="),
    "rar_hidden.rar": (  # 718 bytes
        "UmFyIRoHAQCtH9KLIQQAAAEPK0FbllWKeVUUaf0EVCASzw/pih7O1nxmEgWckpVUM1mMhseLeT4bJEy0RSva4vp1+gtMdOdaLSur"
        "SKxUV8TO57sZE7caNbv+18UX/tK4koRmJkJPaP1AfodAifYQl2QsQ4z5gN6BkdogQmEoTutqb0BfpTX3yT1Xvy2/a7C50LPliVXT"
        "w4zz4vd95gb+NDLi9MxJfMy5uoFiXpE9a6sbbm51H2aGRgVzS0fR3DokwHhlwWazSG9N4aWGOu0te3JJ7sD3Y1K/OZ9BB+jjexLD"
        "/To848SE+hel3ETRH24F7Sy64rS+fmjnDO3vpvxG6ip0dVBuP0pL6YI+FQqEp8kHyE5XxBaOJP7tfLu9YkmUEg9oXTwtAXeuFTGC"
        "uG18tcmfSa6T1F9QDwY4oPjqTiIs/fyfBn48z1n5d5KVlUD7rQUkQvaW54j8ab8mdOKCm3wAEmLP7innYxmfBRINKwo+wAMJxCZd"
        "Nmdyqgv7ZPZa5jq34uoh6beLMsGWI86xkAvrWHiCDL1afTuquoLS2b6TrBFWHBY9YfoMiNuyw5g1bi7VHiJRNf9HWsQ+onSMf2Cm"
        "ZBj9BUT4xNhHukn3gSEkCcAPAW62m5NyeyQsRfqb0jLsdzTrjwzWvyoPhUH9LAo8P+Zl3kRuJPayBXNUAJ7jHFSynolM20MCFeW+"
        "MxeHWH3oG7wqft7VINjcXTxFX0rRRYB4QT1vVHw0Vyva3owBHA/qX0bTL8J4hz80Sn1IgzHrjHtcHdg24QDcWfm/bAA+CjKrqEDm"
        "VIaXXT8BoPMeF1GgHsTCOARnIZVnxU4vxNUnN1nM5OZoge6v0tKsFAWwKn3/etCSBmfWHciBTc1aLXH9LyCZUwHPnDU/FI1L68CK"
        "UNkJUYS2ugRuhK2zA4gdIY7x8YLvGU7JZOvsLeTK2eAxXZVW84rWuvh7jQ=="),
    "rar_hard_link.rar": (  # 191 bytes
        "UmFyIRoHAQAzkrXlCgEFBgAFAQGAgADWQoxXKwIDC7YABLYAIB6FMuuAAAAPbm90ZXMvcmVhZG1lLm1kCgMCcJVm4DST3QEjIE5v"
        "dGVzCgpSZWFkIHRoaXMgZmlyc3QuIEl0IHNheXMgd2hhdCB0aGUgdG9vbCBkb2VzLgpq1xe5NQIDHwAENiAAAAAAgAAAB3NhbWUu"
        "bWQKAwJwlWbgNJPdARMFBAAPbm90ZXMvcmVhZG1lLm1kHXdWUQMFBAA="),
    "rar_copy.rar": (  # 191 bytes
        "UmFyIRoHAQAzkrXlCgEFBgAFAQGAgADWQoxXKwIDC7YABLYAIB6FMuuAAAAPbm90ZXMvcmVhZG1lLm1kCgMCcJVm4DST3QEjIE5v"
        "dGVzCgpSZWFkIHRoaXMgZmlyc3QuIEl0IHNheXMgd2hhdCB0aGUgdG9vbCBkb2VzLgoVR/8LNQIDHwAENiAAAAAAgAAAB2NvcHku"
        "bWQKAwJOIGfgNJPdARMFBQAPbm90ZXMvcmVhZG1lLm1kHXdWUQMFBAA="),
    "rar_volume_first.rar": (  # 923 bytes
        "UmFyIRoHAQBt4SgnCwEFBwEGAQGAgIAAWl3pXCMCEwvTBgToByCs2PMMgAAAB2xvbmcubWQKAwJOIGfgNJPdAWxpbmUgMDAwMCBv"
        "ZiBhIGxvbmcgZmlsZQpsaW5lIDAwMDEgb2YgYSBsb25nIGZpbGUKbGluZSAwMDAyIG9mIGEgbG9uZyBmaWxlCmxpbmUgMDAwMyBv"
        "ZiBhIGxvbmcgZmlsZQpsaW5lIDAwMDQgb2YgYSBsb25nIGZpbGUKbGluZSAwMDA1IG9mIGEgbG9uZyBmaWxlCmxpbmUgMDAwNiBv"
        "ZiBhIGxvbmcgZmlsZQpsaW5lIDAwMDcgb2YgYSBsb25nIGZpbGUKbGluZSAwMDA4IG9mIGEgbG9uZyBmaWxlCmxpbmUgMDAwOSBv"
        "ZiBhIGxvbmcgZmlsZQpsaW5lIDAwMTAgb2YgYSBsb25nIGZpbGUKbGluZSAwMDExIG9mIGEgbG9uZyBmaWxlCmxpbmUgMDAxMiBv"
        "ZiBhIGxvbmcgZmlsZQpsaW5lIDAwMTMgb2YgYSBsb25nIGZpbGUKbGluZSAwMDE0IG9mIGEgbG9uZyBmaWxlCmxpbmUgMDAxNSBv"
        "ZiBhIGxvbmcgZmlsZQpsaW5lIDAwMTYgb2YgYSBsb25nIGZpbGUKbGluZSAwMDE3IG9mIGEgbG9uZyBmaWxlCmxpbmUgMDAxOCBv"
        "ZiBhIGxvbmcgZmlsZQpsaW5lIDAwMTkgb2YgYSBsb25nIGZpbGUKbGluZSAwMDIwIG9mIGEgbG9uZyBmaWxlCmxpbmUgMDAyMSBv"
        "ZiBhIGxvbmcgZmlsZQpsaW5lIDAwMjIgb2YgYSBsb25nIGZpbGUKbGluZSAwMDIzIG9mIGEgbG9uZyBmaWxlCmxpbmUgMDAyNCBv"
        "ZiBhIGxvbmcgZmlsZQpsaW5lIDAwMjUgb2YgYSBsb25nIGZpbGUKbGluZSAwMDI2IG9mIGEgbG9uZyBmaWxlCmxpbmUgMDAyNyBv"
        "ZiBhIGxvbmcgZmlsZQpsaW5lIDAwMjggb2YgYSBsb25nIGZpbGUKbGluZSAwMDI5IG9mIGEgbG9uZyBmaWxlCmxpbmUgMDAzMCBv"
        "ZiBhIGxvbmcgZmlsZQpsaW5lIDAwMzEgb2YgYSBsb25nIGZpbGUKbGluZSAwMDMyIG9mIGEgbG9uZyBmaWxlCmxpbmUgMDAzMyBv"
        "ZiBhIGxvbmcgZmlsZQpsi0dRJgMFBAE="),
    "rar_volume_second.rar": (  # 311 bytes
        "UmFyIRoHAQCpwsTKDAEFBwMBBgEBgICAAG7Lqf0jAgsLlQEE6AcgLJZnEYAAAAdsb25nLm1kCgMCTiBn4DST3QFpbmUgMDAzNCBv"
        "ZiBhIGxvbmcgZmlsZQpsaW5lIDAwMzUgb2YgYSBsb25nIGZpbGUKbGluZSAwMDM2IG9mIGEgbG9uZyBmaWxlCmxpbmUgMDAzNyBv"
        "ZiBhIGxvbmcgZmlsZQpsaW5lIDAwMzggb2YgYSBsb25nIGZpbGUKbGluZSAwMDM5IG9mIGEgbG9uZyBmaWxlCo3QCVwiAgMLsgAE"
        "sgAgrwLJxoAAAAZydW4uc2gKAwKj0GbgNJPdASMhL2Jpbi9zaAplY2hvICJydW4gdGhlIHRvb2wiCnB5dGhvbiB0b29sLnB5ICIk"
        "QCIKHXdWUQMFBAA="),
    "rar_extras.rar": (  # 1054 bytes
        "UmFyIRoHAQDxSdEiDQEFCQgIAQOsggDPgwBgsLobEwMCowAEowAAY+jtyYAAAANDTVRBIG5vdGUgdGhhdCBnb2VzIHdpdGggdGhl"
        "IGFyY2hpdmUuCtZCjFcrAgMLtgAEtgAgHoUy64AAAA9ub3Rlcy9yZWFkbWUubWQKAwJwlWbgNJPdASMgTm90ZXMKClJlYWQgdGhp"
        "cyBmaXJzdC4gSXQgc2F5cyB3aGF0IHRoZSB0b29sIGRvZXMuCo3QCVwiAgMLsgAEsgAgrwLJxoAAAAZydW4uc2gKAwKj0GbgNJPd"
        "ASMhL2Jpbi9zaAplY2hvICJydW4gdGhlIHRvb2wiCnB5dGhvbiB0b29sLnB5ICIkQCIKvNK7UhsCAwsAAQAQgAAABW5vdGVzCgMC"
        "cJVm4DST3QFKDr0VDgMGkAEAkAEAgAAAAlFPDd+vbTQA3wEw1kKMVysCAwu2AAS2ACAehTLrgAAAD25vdGVzL3JlYWRtZS5tZAoD"
        "AnCVZuA0k90B8NyyPioAeSeN0AlcIgIDC7IABLIAIK8CycaAAAAGcnVuLnNoCgMCo9Bm4DST3QEK8dSxIwAgILzSu1IbAgMLAAEA"
        "EIAAAAVub3RlcwoDAnCVZuA0k90BcpGDtBIDBwOoBACoBACAAAACUlICBwV7UkJ9PanCh7QTz4EoAgAAUAAAAAEBAAAAAAAAAADX"
        "AQAA1wEAAAAAAADYAQAAAAAAACgCAAAAAAAAAQABAAAAZ26jWIXuSB+0b3ZrUK9/O1JhciEaBwEA8UnRIg0BBQkICAEDrIIAz4MA"
        "YLC6GxMDAqMABKMAAGPo7cmAAAADQ01UQSBub3RlIHRoYXQgZ29lcyB3aXRoIHRoZSBhcmNoaXZlLgrWQoxXKwIDC7YABLYAIB6F"
        "MuuAAAAPbm90ZXMvcmVhZG1lLm1kCgMCcJVm4DST3QEjIE5vdGVzCgpSZWFkIHRoaXMgZmlyc3QuIEl0IHNheXMgd2hhdCB0aGUg"
        "dG9vbCBkb2VzLgqN0AlcIgIDC7IABLIAIK8CycaAAAAGcnVuLnNoCgMCo9Bm4DST3QEjIS9iaW4vc2gKZWNobyAicnVuIHRoZSB0"
        "b29sIgpweXRob24gdG9vbC5weSAiJEAiCrzSu1IbAgMLAAEAEIAAAAVub3RlcwoDAnCVZuA0k90BSg69FQ4DBpABAJABAIAAAAJR"
        "Tw3fr200AN8BMNZCjFcrAgMLtgAEtgAgHoUy64AAAA9ub3Rlcy9yZWFkbWUubWQKAwJwlWbgNJPdAfDcsj4qAHknjdAJXCICAwuy"
        "AASyACCvAsnGgAAABnJ1bi5zaAoDAqPQZuA0k90BCvHUsSMAICC80rtSGwIDCwABABCAAAAFbm90ZXMKAwJwlWbgNJPdAQAdd1ZR"
        "AwUEAA=="),
    "hand_rar5.rar": (  # 532 bytes
        "UmFyIRoHAQDFGjMyAwEAAIcJzMEeAgI2BDakgwIehTLrAAEPbm90ZXMvcmVhZG1lLm1kIyBOb3RlcwoKUmVhZCB0aGlzIGZpcnN0"
        "LiBJdCBzYXlzIHdoYXQgdGhlIHRvb2wgZG9lcy4KhPPbZS0CAxQABAD/wwIAAAAAAAEJbGF0ZXN0Lm1kEwUBAA9ub3Rlcy9yZWFk"
        "bWUubWSKKYbcLgIDGQAEACAAAAAAAAAHb3V0c2lkZRgFAgAULi5cLi5cZWxzZXdoZXJlXGtleXPzP2BfKQIDFQAFABAAAAAAAAAG"
        "am9pbmVkFAUDARBcPz9cQzpcZWxzZXdoZXJl4IF2PBYCAhgEGKSDAkKXcAYAAQcuLi94Lm1kIyBXcml0dGVuIG9uZSBmb2xkZXIg"
        "dXAK1+7MXhcCAigEQqSDAuq3MOeAAwEHdG9vbC5weQMKERgfJi00O0JJUFdeZWxzeoGIj5adpKuyucDHztXc4+rx+P8GDRTrYIWj"
        "PgIDJSAEFKSDAq1VChkAAQlsb2NrZWQubWQkAQAADwABAgMEBQYHCAkKCwwNDg8AAQIDBAUGBwgJCgsMDQ4PAAAAAAAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAABfu/wyEgMCBgQGpIMCUHdSXQABA0NNVGEgbm90ZVNQfbEUAgIABQDtgwEAAAAAAAEFbm90ZXMZ"
        "sjo1AwUAAA=="),
    "hand_rar4.rar": (  # 716 bytes
        "UmFyIRoHAM+QcwAADQAAAAAAAABrRXQAgC8ANgAAADYAAAACHoUy6wB7jFsdMA8AIAAAAG5vdGVzXHJlYWRtZS5tZCMgTm90ZXMK"
        "ClJlYWQgdGhpcyBmaXJzdC4gSXQgc2F5cyB3aGF0IHRoZSB0b29sIGRvZXMuCtGNdACAJgAyAAAAMgAAAAKvAsnGAHuMWx0wBgAg"
        "AAAAcnVuLnNoIyEvYmluL3NoCmVjaG8gInJ1biB0aGUgdG9vbCIKcHl0aG9uIHRvb2wucHkgIiRAIgpoJXQAgCcAKAAAAEIAAAAC"
        "6rcw5wB7jFsdMwcAIAAAAHRvb2wucHkDChEYHyYtNDtCSVBXXmVsc3qBiI+WnaSrsrnAx87V3OPq8fj/Bg0Uoox0BIQxACAAAAAU"
        "AAAAAq1VChkAe4xbHTAJACAAAABsb2NrZWQubWQAAQIDBAUGBwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAe/F0AII7"
        "ABwAAAAcAAAAAumu4DwAe4xbHTAbACAAAABub3Rlc1ynoKyl4qqoLm1kAAT3BIKQQoCQwAEjIE5vdGVzIGluIGFub3RoZXIgYWxw"
        "aGFiZXQKdi10AIJMABUAAAAVAAAAAg3uI5gAe4xbHTAsACAAAABub3Rlc1xjP3VyID8gPz8/IG5hP3ZlLm1kACDuBVMBAWEBOyCA"
        "bSIhATDvAyMgTm90ZXMgd2l0aCBhY2NlbnRzCnQ0dACAKQAPAAAADwAAAAMWJAKMAHuMWx0wCQD/oQAAbGF0ZXN0Lm1kbm90ZXMv"
        "cmVhZG1lLm1kOnN0AIAnABgAAAAYAAAAAkKXcAYAe4xbHTAHACAAAAAuLlx4Lm1kIyBXcml0dGVuIG9uZSBmb2xkZXIgdXAKODZ0"
        "4IAlAAAAAAAAAAAAAgAAAAAAe4xbHTAFABAAAABub3Rlc8Q9ewBABwA="),
    "hand_rar4_hidden.rar": (  # 84 bytes
        "UmFyIRoHAM6Zc4AADQAAAAAAAAAFIj9ceZaz0O0KJ0Rhfpu41fIPLElmg6C92vcUMU5riKXC3/wZNlNwjarH5AEeO1h1kq/M6QYj"
        "QF16l7TR7gso"),
    "hand_rar4_volume.rar": (  # 120 bytes
        "UmFyIRoHALLvcwEBDQAAAAAAAABSs3QCgCcANgAAAKAPAAACHoUy6wB7jFsdMAcAIAAAAGxvbmcubWQjIE5vdGVzCgpSZWFkIHRo"
        "aXMgZmlyc3QuIEl0IHNheXMgd2hhdCB0aGUgdG9vbCBkb2VzLgrEPXsAQAcA"),
}

if __name__ == "__main__":
    unittest.main()
