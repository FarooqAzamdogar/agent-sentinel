"""What a 7z or a rar archive holds, read from the file's bytes: for the archives a skill carries.

Python's library reads zip and tar and neither of these two, so of a 7z or a rar archive `carried_files` could
only say that it is one. `read(path, wanted)` lists the members of such a file from its bytes, and hands back
the contents of the members the caller wants where the library has a reader for the way they are packed.
Nothing is unpacked to disk, no program is started, and no error leaves `read`: a file that is cut short,
damaged or written to mislead ends in a `Listing` whose `not_read` says why.

Of a 7z archive:

  * the list of members is read, kept plain or packed (7-Zip packs it with LZMA): names, folders, the sizes
    the archive claims, and the members that are symbolic links, which the Unix mode in a member's attributes
    marks. A link's target is the link's contents, and is read when the contents can be;
  * the contents are read of members packed with Copy, LZMA, LZMA2, Deflate or BZip2, and of those with an x86
    BCJ filter before LZMA or LZMA2. Members packed together as one stream (a solid archive) are unpacked from
    the stream's start, only as far as the last member wanted. Behind an x86 filter, the library keeps back
    the last bytes (up to four) of an LZMA stream that has no end mark, as 7-Zip writes it: a member that
    needs those bytes is counted as not read;
  * the contents are not read of members packed any other way (PPMd, BCJ2, Deflate64, zstd, the other filters)
    or encrypted: each wanted member of these is counted in `contents_not_read`. When the list of members is
    itself encrypted, nothing is known of the archive and `names_encrypted` says so. A link that Windows keeps
    as a reparse point is not seen as a link.

Of a rar archive, RAR 5 and RAR 1.5 to 4:

  * the headers are read: names, folders, sizes, which members are encrypted, and links with their targets (a
    RAR 5 header names the target of a symbolic link, a junction, a hard link and a copy of another member; a
    RAR 4 archive made on Unix keeps a symbolic link's target as the member's contents);
  * the contents are read only of members that are stored without compression, not encrypted, and not split
    over volumes: rar's compression has no reader in Python's library. Every other wanted member is counted;
  * of an archive with encrypted headers nothing is known, and of one volume of several only what that
    volume's headers say.

A self-extracting archive of either kind starts with a program, so it is not one of these files by its first
bytes. A header whose checksum does not match is read all the same, and said; no member's own checksum is
compared, since a member is read to a bound and not to its end.

What is read is bounded by reading, whatever sizes the archive claims: the members listed (`max_entries`), the
bytes of headers (`max_header_bytes`), the members handed back and the bytes of each (`max_members_read`,
`max_member_bytes`), and what is unpacked of one archive to reach them (`max_unpacked_bytes`, which also
bounds the packed bytes read for it, and the dictionary an LZMA stream is given). A member not handed back
only because `max_members_read` was reached is not counted as one that could not be read. With `max_entries`
go the bounds on what else the headers may name (`_Limits`): a 7z archive of more packed parts, or of more
members with contents, is not read, and `not_read` says of which it holds too many; a rar archive is read to
a bound on its blocks, and the Unicode names that RAR 3 and 4 keep packed are unpacked to a bound on their bytes.

Both formats are read as their published descriptions give them (7zFormat.txt of the LZMA SDK; "RAR 5.0
archive format", and the technote.txt of RAR 4 with unrar's source for its packed names). The reading was
checked on one PC, under Windows 11 with Python 3.11.9: against 7z archives made with bsdtar 3.8.9 and RAR 5
archives made with RAR 7.23, and against archives written by hand from the descriptions, which those two
programs list as written: the 7z forms bsdtar does not write (bsdtar lists and unpacks them), and RAR 4 and
RAR 5 archives with links (RAR and bsdtar both list them). No archive made by 7-Zip itself was at hand.
"""

from __future__ import annotations

import binascii
import bz2
import codecs
import itertools
import lzma
import os
import stat
import struct
import zlib
from dataclasses import dataclass, field, replace
from typing import BinaryIO, Callable, Protocol

SEVEN_Z = "7z"
RAR = "rar"
START_BYTES = 8  # what kind_of needs

_SEVEN_Z_START = b"7z\xbc\xaf\x27\x1c"
_RAR4_START = b"Rar!\x1a\x07\x00"
_RAR5_START = b"Rar!\x1a\x07\x01\x00"

_CHUNK = 64 * 1024  # packed bytes read, and bytes unpacked, in one step
_SEVEN_Z_FIRST = 32  # the bytes of a 7z archive before its packed streams, which say where its header is
_MAX_LINK_BYTES = 4096  # of a link's target that are read
_MAX_RAR5_HEADER = 2 * 1024 * 1024  # the longest header the RAR 5 description allows
_MAX_CODERS = 32  # coders of one 7z folder, and streams of one coder
_MAX_PARTS = 64  # parts of one section of a 7z header, properties of its list of files, records of a rar header
_MAX_PACKED_HEADERS = 4  # times the list of members of a 7z archive may be packed within itself

# The parts of a 7z header, by the byte that starts each (7zFormat.txt).
_END, _HEADER, _ARCHIVE_PROPERTIES, _MORE_STREAMS, _MAIN_STREAMS, _FILES = 0x00, 0x01, 0x02, 0x03, 0x04, 0x05
_PACK_INFO, _UNPACK_INFO, _SUBSTREAMS, _SIZE, _CRC, _FOLDER = 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B
_UNPACK_SIZES, _STREAM_COUNTS, _EMPTY_STREAM, _EMPTY_FILE, _NAMES = 0x0C, 0x0D, 0x0E, 0x0F, 0x11
_ATTRIBUTES, _PACKED_HEADER = 0x15, 0x17
# The ways a 7z folder is packed that are read here, by their ids.
_COPY, _LZMA, _LZMA2, _DEFLATE, _BZIP2 = b"\x00", b"\x03\x01\x01", b"\x21", b"\x04\x01\x08", b"\x04\x02\x02"
_BCJ_X86 = b"\x03\x03\x01\x03"
_CIPHERS = b"\x06"  # every id that starts so is a cipher: 06 F1 07 01 is 7-Zip's AES

_CUT_SHORT = "ends before its last member does (the file is cut short), so only what comes before was looked at"
_CHECKSUM = "has a header whose checksum does not match, so what is listed of it may be wrong"
_DAMAGED = "holds a header that is not written as the format says, so only what comes before it was looked at"
_VOLUME = "is one volume of an archive in several, so only what this volume's headers say was looked at"
_ENCRYPTED_NAMES = "keeps the list of its members encrypted, so nothing in it was read"
_ENDS_EARLY = "its list of members ends early"
_NOT_AS_SAID = "its list of members is not written as the format says"
_UNPACK_ERRORS = (lzma.LZMAError, zlib.error, OSError, ValueError, EOFError, MemoryError)


@dataclass(frozen=True)
class Entry:
    """One member, as the archive's headers describe it."""

    name: str  # as the archive writes it, with "/" between folders
    size: int  # the unpacked size the archive claims, 0 when it gives none
    is_dir: bool
    is_link: bool  # a symbolic or a hard link
    link_to: str  # where the link leads when the archive says so in its headers, else ""
    encrypted: bool  # its contents are encrypted


@dataclass
class Listing:
    kind: str  # SEVEN_Z or RAR
    entries: list[Entry] = field(default_factory=list)
    members: list[tuple[str, bytes]] = field(default_factory=list)  # contents read: name, at most max_member_bytes
    names_encrypted: bool = False  # the list of names is itself encrypted: nothing is known
    contents_not_read: int = 0  # wanted members whose contents this module could not read
    not_read: str | None = None  # why the archive, or part of it, was not read: it follows "this archive "


class _Bad(Exception):
    """The file is not written as its format says. The text goes between brackets after "this archive starts
    as a 7z archive and cannot be read as one"."""


class _TooMuch(Exception):
    """The archive holds more of something than this module reads. The text follows "this archive "."""


class _Spent(Exception):
    """The bound on what is unpacked of one archive is reached: no more of it is unpacked."""


@dataclass(frozen=True)
class _Limits:
    entries: int
    member_bytes: int
    members_read: int
    unpacked_bytes: int
    header_bytes: int

    @property
    def folders(self) -> int:
        """The folders, and the packed streams, that one 7z header may name: each is a step of reading it."""
        return max(1000, 4 * self.entries)

    @property
    def parts(self) -> int:
        """The members with contents that one 7z header may name."""
        return max(1000, 20 * self.entries)

    @property
    def packed_names(self) -> int:
        """The bytes of names that RAR 3 and 4 keep packed, which are unpacked a byte at a time."""
        return max(10_000, 100 * self.entries)

    @property
    def blocks(self) -> int:
        """The blocks of a rar archive that are looked at: a member's header and the blocks that go with it."""
        return 4 * self.entries + 16


@dataclass
class _Budget:
    unpacked: int  # bytes that may still be unpacked
    packed: int  # packed bytes that may still be read for them


def _more_than(limits: _Limits) -> str:
    return f"holds more than {limits.entries} members, so only the first {limits.entries} were looked at"


def _note(listing: Listing, why: str) -> None:
    if listing.not_read is None:
        listing.not_read = why
    elif why not in listing.not_read:
        listing.not_read = f"{listing.not_read}; it also {why}"


class _File:
    """An archive's bytes, read by their place. Past the file's end there is nothing, and no error."""

    def __init__(self, handle: BinaryIO, size: int) -> None:
        self.handle = handle
        self.size = size

    def at(self, offset: int, size: int) -> bytes:
        if size <= 0 or not 0 <= offset < self.size:
            return b""
        self.handle.seek(offset)
        return self.handle.read(min(size, self.size - offset))


class _Bytes:
    """A header's bytes, read forward. Reading past their end raises _Bad, so no count or size that a header
    claims is believed before the bytes it stands for are there."""

    def __init__(self, data: bytes, at: int = 0, end: int | None = None) -> None:
        self.data = data
        self.at = at
        self.end = len(data) if end is None else end

    def left(self) -> int:
        return self.end - self.at

    def byte(self) -> int:
        if self.at >= self.end:
            raise _Bad(_ENDS_EARLY)
        self.at += 1
        return self.data[self.at - 1]

    def take(self, size: int) -> bytes:
        if not 0 <= size <= self.end - self.at:
            raise _Bad(_ENDS_EARLY)
        self.at += size
        return self.data[self.at - size:self.at]

    def part(self, size: int) -> _Bytes:
        """The next `size` bytes, as a reader of their own."""
        if not 0 <= size <= self.end - self.at:
            raise _Bad(_ENDS_EARLY)
        self.at += size
        return _Bytes(self.data, self.at - size, self.at)

    def number(self) -> int:
        """A number as 7z writes it: the leading one-bits of the first byte count the bytes that follow."""
        first = self.byte()
        mask, value = 0x80, 0
        for index in range(8):
            if not first & mask:
                return value | (first & (mask - 1)) << (8 * index)
            value |= self.byte() << (8 * index)
            mask >>= 1
        return value

    def vint(self) -> int:
        """A number as RAR 5 writes it: seven bits a byte, lowest first, the high bit set on all but the last."""
        value = 0
        for shift in range(0, 70, 7):
            byte = self.byte()
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
        raise _Bad(_NOT_AS_SAID)

    def bits(self, count: int) -> list[bool]:
        """`count` yes-or-no answers, eight to a byte, the first in the byte's high bit."""
        raw = self.take((count + 7) // 8)
        return [bool(raw[index >> 3] & (0x80 >> (index & 7))) for index in range(count)]


# ---- 7z ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Coder:
    method: bytes
    properties: bytes
    ins: int
    outs: int


@dataclass(slots=True)
class _Folder:
    """One packed unit of a 7z archive: the coders that packed it, and the members it unpacks to."""

    coders: tuple[_Coder, ...]
    pairs: tuple[tuple[int, int], ...]  # (a coder's input, the output of another that feeds it)
    packed: tuple[int, ...]  # the inputs that packed streams of the file feed
    sizes: tuple[int, ...] = ()  # what each output unpacks to
    crc: int | None = None
    first_packed: int = 0  # which of the archive's packed streams is its first
    parts: tuple[int, ...] = ()  # the sizes of the members in it, in their order

    def size(self) -> int:
        """What the folder unpacks to: the size of the one output that feeds no other coder."""
        if not self.pairs:
            return self.sizes[-1] if self.sizes else 0
        fed = {pair[1] for pair in self.pairs}
        for index in range(len(self.sizes) - 1, -1, -1):
            if index not in fed:
                return self.sizes[index]
        return 0

    def encrypted(self) -> bool:
        return any(coder.method[:1] == _CIPHERS for coder in self.coders)

    def chain(self) -> list[_Coder] | None:
        """The coders, the one whose work is undone last first, when each takes one stream and gives one and
        one packed stream feeds the row of them. None for any other folder (BCJ2 takes four streams)."""
        if len(self.packed) != 1 or any(coder.ins != 1 or coder.outs != 1 for coder in self.coders):
            return None
        feeds = dict(self.pairs)
        free = set(range(len(self.coders))) - set(feeds.values())
        if len(free) != 1:
            return None
        at = free.pop()
        row: list[_Coder] = [self.coders[at]]
        while at in feeds and len(row) <= len(self.coders):
            at = feeds[at]
            if not 0 <= at < len(self.coders):
                return None
            row.append(self.coders[at])
        return row if len(row) == len(self.coders) and at == self.packed[0] else None


@dataclass
class _Streams:
    start: int = 0  # where the packed streams begin, counted from the end of the file's first 32 bytes
    packed_sizes: list[int] = field(default_factory=list)
    folders: list[_Folder] = field(default_factory=list)
    offsets: list[int] = field(default_factory=list)  # where each packed stream begins, counted likewise


@dataclass(slots=True)
class _Item:
    """A member of a 7z archive, as its list of files describes it."""

    name: str
    has_stream: bool
    is_dir: bool
    mode: int  # the Unix mode, 0 when the archive gives none
    folder: int = -1
    size: int = 0


class _Decoder(Protocol):
    """What the library's readers of a packed stream have in common: lzma's, bz2's and, as _Inflate, zlib's."""

    @property
    def needs_input(self) -> bool: ...

    @property
    def eof(self) -> bool: ...

    def decompress(self, data: bytes, max_length: int = -1) -> bytes: ...


class _Inflate:
    """zlib's reader of a bare Deflate stream, with the face of lzma's and bz2's readers."""

    def __init__(self) -> None:
        self._inner = zlib.decompressobj(-15)
        self._kept = b""
        self.needs_input = True
        self.eof = False

    def decompress(self, data: bytes, max_length: int = -1) -> bytes:
        out = self._inner.decompress(self._kept + data, max(max_length, 0))  # zlib's "no bound" is 0
        self._kept = self._inner.unconsumed_tail
        self.eof = self._inner.eof
        self.needs_input = not self._kept and (max_length < 0 or len(out) < max_length)
        return out


def _decoder(row: list[_Coder], need: int) -> _Decoder | None:
    """What undoes a row of coders, `need` being the most that will be asked of it; None when this module has
    no reader for them. An LZMA dictionary is made no larger than `need`: the archive names its size, and no
    match in the first `need` bytes can reach further back than that."""
    last = row[-1]
    if len(row) == 1 and last.method == _DEFLATE:
        return _Inflate()
    if len(row) == 1 and last.method == _BZIP2:
        return bz2.BZ2Decompressor()
    if len(row) > 2 or any(coder.method != _BCJ_X86 or coder.properties for coder in row[:-1]):
        return None
    filters: list[dict[str, int]] = [{"id": lzma.FILTER_X86} for _ in row[:-1]]
    if last.method == _LZMA and len(last.properties) == 5 and last.properties[0] < 9 * 5 * 5:
        packed = last.properties[0]
        dictionary = struct.unpack("<I", last.properties[1:5])[0]
        filters.append({"id": lzma.FILTER_LZMA1, "dict_size": max(4096, min(dictionary, need)),
                        "lc": packed % 9, "lp": packed // 9 % 5, "pb": packed // 45})
    elif last.method == _LZMA2 and len(last.properties) == 1 and last.properties[0] <= 40:
        code = last.properties[0]
        dictionary = 0xFFFFFFFF if code == 40 else (2 | (code & 1)) << (code // 2 + 11)
        filters.append({"id": lzma.FILTER_LZMA2, "dict_size": max(4096, min(dictionary, need))})
    else:
        return None
    return lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)


class _Unpacked:
    """What one 7z folder unpacks to, read forward and only as far as asked. Every byte it unpacks, and every
    packed byte it reads for that, is taken from the budget: when that is used up it raises _Spent."""

    def __init__(self, file: _File, offset: int, packed: int, decoder: _Decoder | None, budget: _Budget) -> None:
        self.file = file
        self.at = offset
        self.end = offset + packed
        self.decoder = decoder  # None for Copy: the packed bytes are the contents
        self.budget = budget
        self.over = False

    def read(self, size: int) -> bytes:
        """The next `size` bytes, or fewer when the stream ends before them."""
        parts: list[bytes] = []
        while size > 0:
            part = self._some(size)
            if not part:
                break
            parts.append(part)
            size -= len(part)
        return b"".join(parts)

    def skip(self, size: int) -> bool:
        """Pass over the next `size` bytes; whether they were there."""
        if self.decoder is None:
            self.at += size
            return self.at <= self.end
        while size > 0:
            part = self._some(size)
            if not part:
                return False
            size -= len(part)
        return True

    def _some(self, limit: int) -> bytes:
        if self.budget.unpacked <= 0:
            raise _Spent
        limit = min(limit, _CHUNK, self.budget.unpacked)
        if self.decoder is None:
            data = self.file.at(self.at, min(limit, self.end - self.at))
            self.at += len(data)
            self.budget.unpacked -= len(data)
            return data
        while not self.over:
            packed = b""
            if self.decoder.needs_input:
                if self.budget.packed <= 0:
                    raise _Spent
                packed = self.file.at(self.at, min(_CHUNK, self.end - self.at, self.budget.packed))
                if not packed:
                    self.over = True
                    break
                self.at += len(packed)
                self.budget.packed -= len(packed)
            data = self.decoder.decompress(packed, limit)
            if self.decoder.eof:
                self.over = True
            if data:
                self.budget.unpacked -= len(data)
                return data
        return b""


def _count(reader: _Bytes, limits: _Limits) -> int:
    count = reader.number()
    if count > limits.folders:
        raise _TooMuch(f"holds {count} packed parts, more than the {limits.folders} this check reads, so it was "
                       "not read")
    return count


def _digests(reader: _Bytes, count: int) -> list[int | None]:
    """The checksums of `count` things, None for those the archive gives none for."""
    if reader.byte():
        return list(struct.unpack(f"<{count}I", reader.take(4 * count)))
    defined = reader.bits(count)
    given = iter(struct.unpack(f"<{sum(defined)}I", reader.take(4 * sum(defined))))
    return [next(given) if one else None for one in defined]


def _folder(reader: _Bytes, known: dict[tuple[bytes, bytes, int, int], _Coder]) -> _Folder:
    """One folder of a 7z header. `known`: the coders met so far, since most folders of an archive are packed
    the same way."""
    count = reader.number()
    if not 0 < count <= _MAX_CODERS:
        raise _Bad(_NOT_AS_SAID)
    coders: list[_Coder] = []
    for _ in range(count):
        flags = reader.byte()
        if flags & 0xC0:
            raise _Bad(_NOT_AS_SAID)
        method = reader.take(flags & 0x0F)
        ins = outs = 1
        if flags & 0x10:
            ins, outs = reader.number(), reader.number()
            if ins > _MAX_CODERS or outs > _MAX_CODERS:
                raise _Bad(_NOT_AS_SAID)
        key = (method, reader.take(reader.number()) if flags & 0x20 else b"", ins, outs)
        coders.append(known.get(key) or known.setdefault(key, _Coder(*key)))
    if count == 1 and coders[0].ins == 1 and coders[0].outs == 1:
        return _Folder(tuple(coders), (), (0,))
    all_in, all_out = sum(coder.ins for coder in coders), sum(coder.outs for coder in coders)
    if all_out < 1 or all_in < all_out:
        raise _Bad(_NOT_AS_SAID)
    pairs = tuple((reader.number(), reader.number()) for _ in range(all_out - 1))
    if all_in - len(pairs) == 1:
        fed = {pair[0] for pair in pairs}
        packed = tuple(index for index in range(all_in) if index not in fed)[:1]
    else:
        packed = tuple(reader.number() for _ in range(all_in - len(pairs)))
    return _Folder(tuple(coders), pairs, packed)


def _folders(reader: _Bytes, limits: _Limits) -> list[_Folder]:
    if reader.byte() != _FOLDER:
        raise _Bad(_NOT_AS_SAID)
    count = _count(reader, limits)
    if reader.byte():  # the folders are kept in a stream of their own, which 7-Zip does not write
        raise _Bad("it keeps part of its list of members in a place this check does not read")
    folders: list[_Folder] = []
    known: dict[tuple[bytes, bytes, int, int], _Coder] = {}
    streams = 0  # what goes into the coders and what comes out of them, of all folders
    for _ in range(count):
        folders.append(_folder(reader, known))
        streams += 2 * len(folders[-1].pairs) + len(folders[-1].packed) + 1
        if streams > 2 * limits.folders:
            raise _TooMuch(f"holds more than {limits.folders} packed parts, which is all this check reads, so it "
                           "was not read")
    for _ in range(_MAX_PARTS):
        kind = reader.byte()
        if kind == _END:
            return folders
        if kind == _UNPACK_SIZES:
            for folder in folders:
                folder.sizes = tuple(reader.number() for _ in range(len(folder.pairs) + 1))
        elif kind == _CRC:
            for folder, crc in zip(folders, _digests(reader, count)):
                folder.crc = crc
        else:
            raise _Bad(_NOT_AS_SAID)
    raise _Bad(_NOT_AS_SAID)


def _members_of_folders(reader: _Bytes, folders: list[_Folder], limits: _Limits) -> None:
    """The part of a 7z header that says how many members each folder unpacks to, and of what sizes."""
    counts = [1] * len(folders)
    kind = reader.byte()
    for _ in range(_MAX_PARTS):
        if kind in (_SIZE, _CRC, _END):
            break
        if kind == _STREAM_COUNTS:
            counts = [reader.number() for _ in folders]
            if sum(counts) > limits.parts:
                raise _TooMuch(f"holds {sum(counts)} members with contents, more than the {limits.parts} this "
                               "check reads, so it was not read")
        else:
            reader.take(reader.number())
        kind = reader.byte()
    else:
        raise _Bad(_NOT_AS_SAID)
    for folder, count in zip(folders, counts):
        if count == 0:
            folder.parts = ()
            continue
        if kind != _SIZE and count != 1:
            raise _Bad(_NOT_AS_SAID)
        sizes = [reader.number() for _ in range(count - 1)]
        if folder.size() < sum(sizes):
            raise _Bad(_NOT_AS_SAID)
        folder.parts = (*sizes, folder.size() - sum(sizes))
    if kind == _SIZE:
        kind = reader.byte()
    for _ in range(_MAX_PARTS):
        if kind == _END:
            return
        if kind == _CRC:  # only of the members whose folder's own checksum does not stand for them
            _digests(reader, sum(count for folder, count in zip(folders, counts)
                                 if count != 1 or folder.crc is None))
        else:
            reader.take(reader.number())
        kind = reader.byte()
    raise _Bad(_NOT_AS_SAID)


def _streams(reader: _Bytes, limits: _Limits) -> _Streams:
    """The part of a 7z header that says where the packed streams are and how each folder is packed."""
    streams = _Streams()
    members_given = False
    for _ in range(_MAX_PARTS):
        kind = reader.byte()
        if kind == _END:
            break
        if kind == _PACK_INFO:
            streams.start = reader.number()
            count = _count(reader, limits)
            for _ in range(_MAX_PARTS):
                kind = reader.byte()
                if kind == _END:
                    break
                if kind == _SIZE:
                    streams.packed_sizes = [reader.number() for _ in range(count)]
                elif kind == _CRC:
                    _digests(reader, count)
                else:
                    raise _Bad(_NOT_AS_SAID)
            else:
                raise _Bad(_NOT_AS_SAID)
        elif kind == _UNPACK_INFO:
            streams.folders = _folders(reader, limits)
        elif kind == _SUBSTREAMS:
            _members_of_folders(reader, streams.folders, limits)
            members_given = True
        else:
            raise _Bad(_NOT_AS_SAID)
    else:
        raise _Bad(_NOT_AS_SAID)
    first = 0
    for folder in streams.folders:
        if not members_given:
            folder.parts = (folder.size(),)
        folder.first_packed = first
        first += len(folder.packed)
    streams.offsets = list(itertools.accumulate(streams.packed_sizes, initial=streams.start))
    return streams


def _open_folder(file: _File, streams: _Streams, folder: _Folder, budget: _Budget) -> _Unpacked | None:
    """A reader of what a folder unpacks to; None when this module has no reader for the way it is packed."""
    row = folder.chain()
    if row is None or folder.encrypted() or folder.first_packed >= len(streams.packed_sizes):
        return None
    copied = len(row) == 1 and row[0].method == _COPY
    decoder = None if copied else _decoder(row, min(folder.size(), budget.unpacked))
    if decoder is None and not copied:
        return None
    return _Unpacked(file, _SEVEN_Z_FIRST + streams.offsets[folder.first_packed],
                     streams.packed_sizes[folder.first_packed], decoder, budget)


def _packed_header(file: _File, streams: _Streams, listing: Listing, limits: _Limits) -> bytes | None:
    """The list of members that a 7z archive keeps packed; None when it is encrypted."""
    if not streams.folders:
        raise _Bad(_NOT_AS_SAID)
    folder = streams.folders[0]
    if folder.encrypted():
        listing.names_encrypted = True
        _note(listing, _ENCRYPTED_NAMES)
        return None
    size = folder.size()
    if size > limits.header_bytes:
        raise _TooMuch(f"keeps a list of members that unpacks to {size} bytes, more than the {limits.header_bytes} "
                       "this check reads, so it was not read")
    try:
        stream = _open_folder(file, streams, folder, _Budget(size, limits.header_bytes))
        if stream is None:
            raise _Bad("its list of members is packed in a way this check does not read")
        data = stream.read(size)
    except _Spent:
        raise _TooMuch(f"keeps its list of members packed in more than the {limits.header_bytes} bytes this check "
                       "reads, so it was not read") from None
    except _UNPACK_ERRORS as problem:
        raise _Bad(f"its packed list of members cannot be unpacked: {type(problem).__name__}") from None
    if len(data) < size:
        raise _Bad(_ENDS_EARLY)
    if folder.crc is not None and binascii.crc32(data) != folder.crc:
        _note(listing, _CHECKSUM)
    return data


def _names(prop: _Bytes, count: int) -> list[str]:
    """The first `count` names of a 7z archive: each in UTF-16, lowest byte first, with a zero after it. Fewer
    when the archive holds fewer: what follows the last zero is no name."""
    names: list[str] = []
    decoder = codecs.getincrementaldecoder("utf-16-le")("replace")
    pieces: list[str] = []  # of the name that has not ended yet
    for at in range(prop.at, prop.end, _CHUNK):
        first, *others = decoder.decode(prop.data[at:min(at + _CHUNK, prop.end)]).split("\x00")
        pieces.append(first)
        for other in others:
            names.append("".join(pieces))
            pieces = [other]
        if len(names) >= count:
            break
    return names[:count]


def _files(reader: _Bytes, limits: _Limits) -> tuple[int, list[_Item]]:
    """How many members a 7z archive says it has, and the first of them, as many as are looked at."""
    total = reader.number()
    count = min(total, limits.entries)
    without_stream = [False] * count
    empty_files: _Bytes | None = None
    names: list[str] = []
    attributes = [0] * count
    for _ in range(_MAX_PARTS):
        kind = reader.number()
        if kind == _END:
            break
        prop = reader.part(reader.number())
        if kind == _EMPTY_STREAM:
            if total > 8 * prop.left():
                raise _Bad(_NOT_AS_SAID)
            without_stream = prop.bits(count)
        elif kind == _EMPTY_FILE:
            empty_files = prop
        elif kind == _NAMES:
            if prop.byte():
                raise _Bad("it keeps its names in a place this check does not read")
            names = _names(prop, count)
        elif kind == _ATTRIBUTES:
            defined = [True] * count if prop.byte() else prop.part((total + 7) // 8).bits(count)
            if prop.byte():
                raise _Bad("it keeps its members' attributes in a place this check does not read")
            for index, given in enumerate(defined):
                if given:
                    attributes[index] = struct.unpack("<I", prop.take(4))[0]
    else:
        raise _Bad(_NOT_AS_SAID)
    if len(names) < count:  # 7-Zip writes a name for every member, and refuses an archive with fewer
        raise _Bad(_ENDS_EARLY)
    # A member without a stream is a folder, unless the archive marks it as an empty file.
    marked = empty_files.bits(sum(without_stream)) if empty_files is not None else []
    items: list[_Item] = []
    seen = 0
    for index in range(count):
        is_dir = False
        if without_stream[index]:
            is_dir = not (seen < len(marked) and marked[seen])
            seen += 1
        mode = attributes[index] >> 16 if attributes[index] & 0x8000 else 0  # 0x8000: a Unix mode is kept above
        items.append(_Item(names[index], not without_stream[index], is_dir, mode))
    return total, items


def _read_7z(file: _File, listing: Listing, wanted: Callable[[str], bool], limits: _Limits) -> None:
    start = file.at(0, _SEVEN_Z_FIRST)
    if len(start) < _SEVEN_Z_FIRST:
        raise _Bad(f"it ends within its first {_SEVEN_Z_FIRST} bytes")
    offset, size, crc = struct.unpack("<QQI", start[12:32])
    if binascii.crc32(start[12:32]) != struct.unpack("<I", start[8:12])[0]:
        _note(listing, _CHECKSUM)
    if size == 0:  # an archive of nothing has no list of members
        return
    if size > limits.header_bytes:
        raise _TooMuch(f"keeps a list of members of {size} bytes, more than the {limits.header_bytes} this check "
                       "reads, so it was not read")
    header = file.at(_SEVEN_Z_FIRST + offset, size)
    if len(header) < size:
        raise _Bad("it ends before its list of members, which a 7z archive keeps at its end: the file is cut short")
    if binascii.crc32(header) != crc:
        _note(listing, _CHECKSUM)
    for _ in range(_MAX_PACKED_HEADERS):
        reader = _Bytes(header)
        kind = reader.byte()
        if kind == _HEADER:
            break
        if kind != _PACKED_HEADER:
            raise _Bad(_NOT_AS_SAID)
        unpacked = _packed_header(file, _streams(reader, limits), listing, limits)
        if unpacked is None:
            return
        header = unpacked
    else:
        raise _Bad(_NOT_AS_SAID)
    streams = _Streams()
    total, items = 0, []
    for _ in range(_MAX_PARTS):
        kind = reader.byte()
        if kind == _END:
            break
        if kind == _ARCHIVE_PROPERTIES:
            for _ in range(_MAX_PARTS):
                if reader.byte() == _END:
                    break
                reader.take(reader.number())
            else:
                raise _Bad(_NOT_AS_SAID)
        elif kind == _MORE_STREAMS:
            _streams(reader, limits)
        elif kind == _MAIN_STREAMS:
            streams = _streams(reader, limits)
        elif kind == _FILES:
            total, items = _files(reader, limits)
        else:
            raise _Bad(_NOT_AS_SAID)
    else:
        raise _Bad(_NOT_AS_SAID)
    if total > len(items):
        _note(listing, _more_than(limits))
    # The members with contents take the folders' parts in their order.
    parts = ((index, size) for index, folder in enumerate(streams.folders) for size in folder.parts)
    for item in items:
        if item.has_stream:
            item.folder, item.size = next(parts, (-1, 0))
    listing.entries = [
        Entry(item.name, item.size, item.is_dir, stat.S_ISLNK(item.mode), "",
              item.folder >= 0 and streams.folders[item.folder].encrypted())
        for item in items]
    _contents_7z(file, listing, items, streams, wanted, limits)


def _contents_7z(file: _File, listing: Listing, items: list[_Item], streams: _Streams,
                 wanted: Callable[[str], bool], limits: _Limits) -> None:
    """Hand back the wanted members of a 7z archive, and put each link's target in its entry."""
    budget = _Budget(limits.unpacked_bytes, limits.unpacked_bytes)
    groups: dict[int, list[int]] = {}  # the members with contents that each folder unpacks to, in their order
    for index, item in enumerate(items):
        if item.folder >= 0 and item.size > 0:
            groups.setdefault(item.folder, []).append(index)
    for number, group in groups.items():
        links = {index for index in group
                 if listing.entries[index].is_link and items[index].size <= _MAX_LINK_BYTES}
        asked = {index for index in group
                 if not listing.entries[index].is_link and wanted(items[index].name.lower())}
        if not links and not asked:
            continue
        handed: set[int] = set()
        stream = None
        try:
            stream = _open_folder(file, streams, streams.folders[number], budget)
            before = 0  # bytes of the folder that lie before the next member and are not passed over yet
            for index in group if stream is not None else ():
                size = items[index].size
                take = 0
                if index in links:
                    take = size
                elif index in asked and len(listing.members) < limits.members_read:
                    take = min(size, limits.member_bytes)
                if not take:
                    before += size
                    continue
                if not stream.skip(before):
                    break
                data = stream.read(take)
                if len(data) < take:
                    break
                before = size - take
                if index in links:
                    listing.entries[index] = replace(listing.entries[index], link_to=data.decode("utf-8", "replace"))
                else:
                    listing.members.append((items[index].name, data))
                    handed.add(index)
        except _Spent:
            _note(listing, f"unpacks to more than {limits.unpacked_bytes} bytes before the members wanted of it "
                           "are reached, so some of them were not read")
        except _UNPACK_ERRORS:
            pass
        # A member passed over only because enough members were handed back is not one that could not be read.
        if stream is None or (len(listing.members) < limits.members_read and limits.member_bytes > 0):
            listing.contents_not_read += len(asked - handed)


# ---- rar --------------------------------------------------------------------------------------------------


def _hand_back(file: _File, listing: Listing, name: str, at: int, size: int, limits: _Limits) -> None:
    """Hand back a member of a rar archive whose contents are the `size` bytes at `at` of the file."""
    if len(listing.members) >= limits.members_read or limits.member_bytes <= 0 or size <= 0:
        return
    take = min(size, limits.member_bytes)
    data = file.at(at, take)
    if len(data) == take:
        listing.members.append((name, data))
    else:
        listing.contents_not_read += 1


def _rar5_file(header: bytes, block: _Bytes, extra: int) -> tuple[Entry, bool, int]:
    """A member's header of a RAR 5 archive: the member, whether it is stored as it is, and the size it claims
    (-1 when it gives none)."""
    flags, unpacked = block.vint(), block.vint()
    block.vint()  # attributes
    block.take((4 if flags & 0x02 else 0) + (4 if flags & 0x04 else 0))  # the time and the checksum
    packing = block.vint()
    block.vint()  # the system it was made on
    name = block.take(block.vint()).decode("utf-8", "replace")
    if extra > block.left():
        raise _Bad(_NOT_AS_SAID)
    encrypted = is_link = False
    link_to = ""
    records = _Bytes(header, len(header) - extra)
    try:
        for _ in range(_MAX_PARTS):  # RAR writes seven kinds of record, each once at most
            if not records.left():
                break
            record = records.part(records.vint())
            kind = record.vint()
            if kind == 0x01:
                encrypted = True
            elif kind == 0x05:  # a link, or a copy of another member: its kind, its flags, and the target
                record.vint()
                record.vint()
                link_to = record.take(record.vint()).decode("utf-8", "replace")
                is_link = True
    except _Bad:
        pass  # the records that could be read stand
    size = 0 if flags & 0x08 else unpacked
    entry = Entry(name, size, bool(flags & 0x01), is_link, link_to, encrypted)
    return entry, (packing >> 7) & 0x07 == 0, -1 if flags & 0x08 else unpacked


def _read_rar5(file: _File, listing: Listing, wanted: Callable[[str], bool], limits: _Limits) -> None:
    at = len(_RAR5_START)
    headers_left = limits.header_bytes
    for _ in range(limits.blocks):
        start = file.at(at, 7)
        if not start:
            return
        if len(start) < 7:
            _note(listing, _CUT_SHORT)
            return
        # The header's checksum, then its size in at most three bytes, then the header.
        size = used = 0
        for used in range(1, 4):
            size |= (start[3 + used] & 0x7F) << (7 * (used - 1))
            if not start[3 + used] & 0x80:
                break
        else:
            _note(listing, _DAMAGED)
            return
        if not 0 < size <= _MAX_RAR5_HEADER:
            _note(listing, _DAMAGED)
            return
        headers_left -= 4 + used + size
        if headers_left < 0:
            _note(listing, f"holds more than {limits.header_bytes} bytes of headers, so only the members "
                           "before that were looked at")
            return
        header = file.at(at + 4 + used, size)
        if len(header) < size:
            _note(listing, _CUT_SHORT)
            return
        if binascii.crc32(start[4:4 + used] + header) != struct.unpack("<I", start[:4])[0]:
            _note(listing, _CHECKSUM)
        block = _Bytes(header)
        try:
            kind, flags = block.vint(), block.vint()
            extra = block.vint() if flags & 0x01 else 0
            data = block.vint() if flags & 0x02 else 0
            data_at = at + 4 + used + size
            if kind == 4:  # the headers after this one are encrypted
                listing.names_encrypted = True
                _note(listing, _ENCRYPTED_NAMES)
                return
            if kind == 5:  # the archive's end
                return
            if kind == 1 and block.vint() & 0x01:
                _note(listing, _VOLUME)
            if kind == 2:
                if len(listing.entries) >= limits.entries:
                    _note(listing, _more_than(limits))
                    return
                entry, stored, claimed = _rar5_file(header, block, extra)
                listing.entries.append(entry)
                if not entry.is_dir and not entry.is_link and (data or claimed > 0) and wanted(entry.name.lower()):
                    if stored and not entry.encrypted and not (flags & 0x18):  # 0x18: split over volumes
                        _hand_back(file, listing, entry.name, data_at, data if claimed < 0 else min(data, claimed),
                                   limits)
                    else:
                        listing.contents_not_read += 1
        except _Bad:
            _note(listing, _DAMAGED)
            return
        at = data_at + data
        if at > file.size:
            _note(listing, _CUT_SHORT)
            return
    _note(listing, f"holds more than {limits.blocks} blocks, so only those were looked at")


def _rar4_name(raw: bytes, flags: int, unpack: bool) -> str:
    """A member's name in a RAR 1.5 to 4 archive, with "/" between folders. `unpack`: whether to unpack the
    name in Unicode, when the archive keeps one."""
    name = ""
    if flags & 0x200 and b"\x00" in raw:  # the name in the system's own characters, a zero, the name in Unicode
        raw, _, packed = raw.partition(b"\x00")
        name = _rar4_unicode(raw, packed) if packed and unpack else ""
    if not name:  # in UTF-8, as later versions write it, or in a code page that the archive does not name
        try:
            name = raw.decode("utf-8")
        except UnicodeDecodeError:
            name = raw.decode("cp437")
    return name.replace("\\", "/")


def _rar4_unicode(plain: bytes, packed: bytes) -> str:
    """Unpack a Unicode name as RAR 3 and 4 pack it (after EncodeFileName::Decode of unrar): two bits say how
    each next character is written, against the name in the system's own characters."""
    high = packed[0] << 8
    units: list[int] = []  # of UTF-16
    at, flags, bits, size = 1, 0, 0, len(packed)
    while at < size:
        if not bits:
            flags, bits = packed[at], 8
            at += 1
        how, flags, bits = flags >> 6, (flags << 2) & 0xFF, bits - 2
        if at >= size:
            break
        if how == 0:  # one byte, the high byte zero
            units.append(packed[at])
            at += 1
        elif how == 1:  # one byte, with the name's common high byte
            units.append(packed[at] | high)
            at += 1
        elif how == 2:  # both bytes
            if at + 1 >= size:
                break
            units.append(packed[at] | packed[at + 1] << 8)
            at += 2
        else:  # a run taken from the plain name, as it is or each byte moved by a correction
            length = packed[at]
            at += 1
            run = plain[len(units):len(units) + (length & 0x7F) + 2]
            if length & 0x80:
                if at >= size:
                    break
                correction = packed[at]
                at += 1
                units.extend(((byte + correction) & 0xFF) | high for byte in run)
            else:
                units.extend(run)
    return struct.pack(f"<{len(units)}H", *units).decode("utf-16-le", "replace")


def _read_rar4(file: _File, listing: Listing, wanted: Callable[[str], bool], limits: _Limits) -> None:
    at = len(_RAR4_START)
    headers_left = limits.header_bytes
    names_left = limits.packed_names
    for _ in range(limits.blocks):
        start = file.at(at, 7)
        if not start:
            return
        if len(start) < 7:
            _note(listing, _CUT_SHORT)
            return
        crc, kind, flags, size = struct.unpack("<HBHH", start)
        if size < 7:
            _note(listing, _DAMAGED)
            return
        headers_left -= size
        if headers_left < 0:
            _note(listing, f"holds more than {limits.header_bytes} bytes of headers, so only the members "
                           "before that were looked at")
            return
        header = file.at(at, size)
        if len(header) < size:
            _note(listing, _CUT_SHORT)
            return
        data = 0
        if kind in (0x74, 0x7A):  # a member, or a block of the same form that goes with one
            if size < 32 + (8 if flags & 0x100 else 0):
                _note(listing, _DAMAGED)
                return
            data, unpacked, system, _, _, version, method, name_size, attributes = struct.unpack(
                "<IIBIIBBHI", header[7:32])
            name_at = 32
            if flags & 0x100:  # the high halves of sizes past four gigabytes
                high = struct.unpack("<II", header[32:40])
                data, unpacked, name_at = data | high[0] << 32, unpacked | high[1] << 32, 40
            if name_at + name_size > size:
                _note(listing, _DAMAGED)
                return
        elif flags & 0x8000:
            if size < 11:
                _note(listing, _DAMAGED)
                return
            data = struct.unpack("<I", header[7:11])[0]
        # A header that carries a comment of the old kind has a checksum of its first part only.
        with_comment = (kind == 0x73 and flags & 0x02) or (kind == 0x74 and flags & 0x08)
        if not with_comment and binascii.crc32(header[2:]) & 0xFFFF != crc:
            _note(listing, _CHECKSUM)
        if kind == 0x73:  # the archive's own header
            if flags & 0x80:
                listing.names_encrypted = True
                _note(listing, _ENCRYPTED_NAMES)
                return
            if flags & 0x01:
                _note(listing, _VOLUME)
        elif kind == 0x7B:  # the archive's end
            return
        elif kind == 0x74:
            if len(listing.entries) >= limits.entries:
                _note(listing, _more_than(limits))
                return
            name = _rar4_name(header[name_at:name_at + name_size], flags, names_left > 0)
            if flags & 0x200 and names_left > 0:
                names_left -= name_size
                if names_left <= 0:
                    _note(listing, f"keeps more than {limits.packed_names} bytes of names in Unicode, so the "
                                   "names after those are given in the plain form the archive also keeps")
            is_dir = (flags & 0xE0) == 0xE0 or (version < 20 and bool(attributes & 0x10))
            is_link = system == 3 and stat.S_ISLNK(attributes)  # made on Unix: the attributes are the mode
            encrypted = bool(flags & 0x04)
            plain = method == 0x30 and not encrypted and not (flags & 0x03)  # 0x03: split over volumes
            link_to = ""
            if is_link and plain and 0 < data <= _MAX_LINK_BYTES:  # the target is the member's contents
                target = file.at(at + size, data)
                link_to = target.decode("utf-8", "replace") if len(target) == data else ""
            listing.entries.append(Entry(name, unpacked, is_dir, is_link, link_to, encrypted))
            if not is_dir and not is_link and (data or unpacked) and wanted(name.lower()):
                if plain:
                    _hand_back(file, listing, name, at + size, min(data, unpacked), limits)
                else:
                    listing.contents_not_read += 1
        at += size + data
        if at > file.size:
            _note(listing, _CUT_SHORT)
            return
    _note(listing, f"holds more than {limits.blocks} blocks, so only those were looked at")


# ---- both -------------------------------------------------------------------------------------------------


def kind_of(start: bytes) -> str | None:
    """Which of the two a file is, by its first START_BYTES; None for any other file."""
    if start[:6] == _SEVEN_Z_START:
        return SEVEN_Z
    if start[:8] == _RAR5_START or start[:7] == _RAR4_START:
        return RAR
    return None


def _read_open(handle: BinaryIO, size: int, wanted: Callable[[str], bool], limits: _Limits) -> Listing | None:
    """`read`, of a file that is open and `size` bytes long."""
    file = _File(handle, size)
    try:
        start = file.at(0, START_BYTES)
    except (OSError, ValueError):
        return None
    kind = kind_of(start)
    if kind is None:
        return None
    listing = Listing(kind)
    try:
        if kind == SEVEN_Z:
            _read_7z(file, listing, wanted, limits)
        elif start[:8] == _RAR5_START:
            _read_rar5(file, listing, wanted, limits)
        else:
            _read_rar4(file, listing, wanted, limits)
    except _TooMuch as problem:
        _note(listing, str(problem))
    except Exception as problem:  # noqa: BLE001  (whatever a file brings about, it ends here and is said)
        why = str(problem) if isinstance(problem, _Bad) else type(problem).__name__
        if listing.entries:
            _note(listing, f"could not be read to its end ({why}), so only its start was looked at")
        else:
            _note(listing, f"starts as a {kind} archive and cannot be read as one ({why})")
    return listing


def read(path: str, wanted: Callable[[str], bool], *, max_entries: int = 5_000, max_member_bytes: int = 256 * 1024,
         max_members_read: int = 40, max_unpacked_bytes: int = 64 * 1024 * 1024,
         max_header_bytes: int = 16 * 1024 * 1024) -> Listing | None:
    """What a 7z or a rar archive holds; None for a file that is neither by its first bytes, and for one that
    cannot be opened. `wanted(name in lower case)` says which members' contents to hand back."""
    limits = _Limits(max(max_entries, 0), max(max_member_bytes, 0), max(max_members_read, 0),
                     max(max_unpacked_bytes, 0), max(max_header_bytes, 0))
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return None
        with open(path, "rb") as handle:
            return _read_open(handle, os.fstat(handle.fileno()).st_size, wanted, limits)
    except OSError:
        return None
