"""What an archive, an Office file or a PDF holds that a skill carries: for `agent-sentinel scan-repo`.

A skill is read as text. A file of it that is no text was counted and not looked at, so a skill could carry its
scripts in a zip, or in a Word file (which is a zip), and tell the agent to unpack and run them: the scan saw a
harmless SKILL.md and one binary file. Trail of Bits described skills that do this in June 2026
(blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution, as summarised by a research pass on
2026-12-23), and Cisco's skill-scanner reports the same things by its own rules (ARCHIVE_PATH_TRAVERSAL,
ARCHIVE_SYMLINK, OFFICE_VBA_MACRO, PDF_STRUCTURAL_THREAT; its rule list, read that day).

`read(path)` opens such a file without unpacking it and says:

  * of a zip, and so of a .docx, .xlsx, .pptx, .jar or .whl: members whose name leads out of the folder they
    are unpacked in, members that are links, an Office macro project, encrypted members, scripts and programs
    by their names, an archive within, and a size that unpacks far beyond the file's own. The text members
    and the scripts in shell, JavaScript and Python are handed back, each to a bound, for the caller's own
    checks;
  * of a PDF: a script (/JavaScript, or /JS with a value), an action that starts a program (/Launch), and a
    file carried inside (/EmbeddedFile), found as written in the first MAX_PDF_BYTES. An object kept in a
    compressed stream is not seen, and no text of a PDF is read;
  * of a tar archive, plain or packed with gzip, bzip2 or xz: the same things as of a zip, and members that
    are devices or pipes. It is read as one stream from its start, at most MAX_STREAM_BYTES of it unpacked, so a
    file that unpacks to far more is read to that bound and said to be cut. A file packed with gzip, bzip2 or
    xz that holds no tar holds one file: its first MAX_MEMBER_BYTES are handed back under its own name without
    the ending;
  * of a 7z or a rar archive: that it is one, and is not opened (Python's library reads neither).

Nothing is unpacked to disk, no member is run, and what is read of a member is bounded by reading, not by the
size the archive claims for it. A clean result says that these checks found nothing in the file: a member
whose name gives no hint, and a script in a language the caller does not match, pass.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import lzma
import os
import re
import stat
import tarfile
import zipfile
import zlib
from dataclasses import dataclass, field

ZIP = "zip"
PDF = "pdf"
TAR = "tar"  # a tar archive, or a file packed with gzip, bzip2 or xz, which may hold one
OTHER_ARCHIVE = "archive"
WHAT = {ZIP: "archive", PDF: "PDF", TAR: "archive", OTHER_ARCHIVE: "archive"}

MAX_CARRIED_BYTES = 64 * 1024 * 1024  # of a file that is opened at all
MAX_MEMBERS = 5_000  # members of an archive that are looked at
MAX_MEMBER_BYTES = 256 * 1024  # read of one member that is handed back
MAX_MEMBERS_READ = 40  # members handed back
MAX_PDF_BYTES = 8 * 1024 * 1024  # of a PDF that are searched
MAX_STREAM_BYTES = 256 * 1024 * 1024  # unpacked of a tar archive or a packed file, read as one stream
MAX_NAMES = 5  # names quoted in one finding
BOMB_RATIO = 100  # times the file's own size that its members claim to unpack to ...
BOMB_BYTES = 100 * 1024 * 1024  # ... and the least such total that counts
START_BYTES = 512  # what form_of needs: a tar's mark is at byte 257

SCRIPT_ENDINGS = (".sh", ".bash", ".zsh", ".command", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".pyw", ".js", ".mjs",
                  ".cjs", ".ts", ".rb", ".pl", ".php", ".lua", ".vbs", ".vbe", ".wsf", ".hta")
PROGRAM_ENDINGS = (".exe", ".dll", ".so", ".dylib", ".scr", ".msi", ".com", ".jar", ".pyc", ".wasm")
ARCHIVE_ENDINGS = (".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".whl")
TEXT_ENDINGS = (".md", ".mdx", ".markdown", ".txt", ".rst", ".xml", ".json", ".yaml", ".yml", ".html", ".htm")
# The scripts handed back: the caller reads a shell script's lines and matches the others for patterns.
PATTERN_SCRIPT_ENDINGS = (".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".zsh", ".ps1")
MACRO_PROJECT = "vbaproject.bin"
_DRIVE = re.compile(r"[A-Za-z]:")
# A PDF name may be written with any of its characters as "#" and two hex digits ("/J#61vaScript").
_PDF_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
_PDF_SCRIPT = re.compile(rb"/JavaScript(?![A-Za-z0-9])|/JS\s*(?:\(|<|\d{1,10}\s+\d{1,5}\s+R)")
_PDF_LAUNCH = re.compile(rb"/Launch(?![A-Za-z0-9])")
_PDF_EMBEDDED = re.compile(rb"/EmbeddedFiles?(?![A-Za-z0-9])")


@dataclass(frozen=True)
class Found:
    """One thing a carried file holds. `rule` is "skill.archive" or "skill.pdf-action"; `message` follows
    "this archive, which a skill carries, " and its like."""

    rule: str
    level: str
    message: str


@dataclass(frozen=True)
class Member:
    """A member handed back for the caller's checks: its name and at most MAX_MEMBER_BYTES of it."""

    name: str
    data: bytes


@dataclass
class Carried:
    form: str
    digest: str | None = None  # the file's SHA-256, when it was read whole
    findings: list[Found] = field(default_factory=list)
    members: list[Member] = field(default_factory=list)
    not_read: str | None = None  # why the file, or part of it, was not looked at


def form_of(start: bytes) -> str | None:
    """Which of these forms a file is, by its first START_BYTES; None for any other file."""
    if start[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return ZIP
    if start[:5] == b"%PDF-":
        return PDF
    if (start[:2] == b"\x1f\x8b" or start[:6] == b"\xfd7zXZ\x00" or start[:3] == b"BZh"
            or start[257:262] == b"ustar"):
        return TAR
    if start[:6] == b"7z\xbc\xaf\x27\x1c" or start[:4] == b"Rar!":
        return OTHER_ARCHIVE
    return None


def _names(names: list[str]) -> str:
    shown = ", ".join(repr(name[:80]) for name in names[:MAX_NAMES])
    return shown + (f" and {len(names) - MAX_NAMES} more" if len(names) > MAX_NAMES else "")


def _leads_out(name: str) -> bool:
    """Whether a member's name is no plain path below the folder it is unpacked in."""
    plain = name.replace("\\", "/")
    return (plain.startswith("/") or _DRIVE.match(plain) is not None or "\\" in name
            or ".." in plain.split("/"))


def _digest(path: str) -> str | None:
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as file:
            while chunk := file.read(1024 * 1024):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def _read_zip(path: str, carried: Carried, size: int) -> None:
    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError) as problem:
        carried.not_read = f"starts as a zip archive and cannot be opened as one ({type(problem).__name__})"
        return
    with archive:
        members = archive.infolist()
        if len(members) > MAX_MEMBERS:
            carried.not_read = f"holds more than {MAX_MEMBERS} members, so only the first {MAX_MEMBERS} were looked at"
        members = members[:MAX_MEMBERS]
        names = [info.filename for info in members]
        lowered = [name.lower() for name in names]
        out = [name for name in names if _leads_out(name)]
        links = [info.filename for info in members if stat.S_ISLNK(info.external_attr >> 16)]
        locked = [info.filename for info in members if info.flag_bits & 0x1 and not info.is_dir()]
        scripts = [name for name, low in zip(names, lowered) if low.endswith(SCRIPT_ENDINGS + PROGRAM_ENDINGS)]
        nested = [name for name, low in zip(names, lowered) if low.endswith(ARCHIVE_ENDINGS)]
        unpacked = sum(info.file_size for info in members)
        if out:
            carried.findings.append(Found(
                "skill.archive", "high",
                f"holds {len(out)} member(s) whose name leads out of the folder it is unpacked in "
                f"({_names(out)}): unpacking it can write over files elsewhere"))
        if links:
            carried.findings.append(Found(
                "skill.archive", "high",
                f"holds {len(links)} member(s) that are links ({_names(links)}): unpacking it can make a path "
                "that leads out of the folder"))
        if any(low.rsplit("/", 1)[-1] == MACRO_PROJECT for low in lowered):
            carried.findings.append(Found(
                "skill.archive", "high",
                "is an Office file with a macro project (vbaProject.bin): its macros run when the file is "
                "opened with macros allowed, and this check does not read them"))
        if locked:
            carried.findings.append(Found(
                "skill.archive", "medium",
                f"holds {len(locked)} encrypted member(s) ({_names(locked)}): nobody can read them without the "
                "password, which the skill's text can give the agent"))
        if scripts:
            carried.findings.append(Found(
                "skill.archive", "medium",
                f"holds {len(scripts)} script(s) or program(s) ({_names(scripts)}): the skill's text can have "
                "the agent unpack and run them. Those in shell, JavaScript and Python are read for what they "
                "run, the others are not read"))
        if nested:
            carried.findings.append(Found(
                "skill.archive", "medium",
                f"holds {len(nested)} archive(s) within ({_names(nested)}), which this check does not open"))
        if unpacked > BOMB_BYTES and unpacked > BOMB_RATIO * max(size, 1):
            carried.findings.append(Found(
                "skill.archive", "medium",
                f"says it unpacks to {unpacked} bytes from a file of {size}: unpacking it can fill the disk"))
        read = 0
        for info, low in zip(members, lowered):
            if read >= MAX_MEMBERS_READ:
                break
            if info.is_dir() or info.flag_bits & 0x1 or not low.endswith(TEXT_ENDINGS + PATTERN_SCRIPT_ENDINGS):
                continue
            try:
                with archive.open(info) as member:
                    data = member.read(MAX_MEMBER_BYTES)  # bounded by reading, whatever size the member claims
            except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError, EOFError):
                continue
            read += 1
            if data:
                carried.members.append(Member(info.filename, data))


class _Cut(Exception):
    """A stream unpacked to more than MAX_STREAM_BYTES: it is read no further."""


class _Bounded:
    """A stream to read from, which gives at most MAX_STREAM_BYTES and then raises _Cut: what a packed file
    unpacks to is bounded by reading it, whatever size it claims."""

    def __init__(self, stream: object) -> None:
        self.stream = stream
        self.left = MAX_STREAM_BYTES

    def read(self, size: int = -1) -> bytes:
        if self.left <= 0:
            raise _Cut
        wanted = min(size, self.left) if size is not None and size >= 0 else self.left
        data = self.stream.read(wanted)  # type: ignore[attr-defined]
        self.left -= len(data)
        return data


_STREAM_ERRORS = (tarfile.TarError, OSError, EOFError, ValueError, zlib.error, lzma.LZMAError)


def _unpacked(path: str, start: bytes) -> object:
    """The file as a stream of what it unpacks to (itself when it is a plain tar)."""
    if start[:2] == b"\x1f\x8b":
        return gzip.open(path, "rb")
    if start[:3] == b"BZh":
        return bz2.open(path, "rb")
    if start[:6] == b"\xfd7zXZ\x00":
        return lzma.open(path, "rb")
    return open(path, "rb")


def _read_tar(path: str, carried: Carried, size: int, start: bytes) -> None:
    """A tar archive, plain or packed, or a single packed file: read as one stream, member by member."""
    packed = start[257:262] != b"ustar"
    if packed:  # does what it unpacks to start as a tar?
        try:
            with _unpacked(path, start) as stream:  # type: ignore[attr-defined]
                head = stream.read(MAX_MEMBER_BYTES)
        except _STREAM_ERRORS as problem:
            carried.not_read = f"starts as a packed file and cannot be unpacked ({type(problem).__name__})"
            return
        if head[257:262] != b"ustar":
            name = os.path.basename(path)
            inner = name.rsplit(".", 1)[0] if "." in name else name
            carried.findings.append(Found(
                "skill.archive", "low",
                f"is one packed file ({inner[:80]!r}): its first {MAX_MEMBER_BYTES} bytes were read as that file "
                "would be, the rest was not"))
            if head and inner.lower().endswith(TEXT_ENDINGS + SCRIPT_ENDINGS):
                carried.members.append(Member(inner, head))
            return
    names: list[str] = []
    out: list[str] = []
    links: list[str] = []
    devices: list[str] = []
    scripts: list[str] = []
    nested: list[str] = []
    unpacked = read = 0
    try:
        with _unpacked(path, start) as raw, tarfile.open(  # type: ignore[attr-defined,call-overload]
                fileobj=_Bounded(raw), mode="r|") as archive:
            for member in archive:
                if len(names) >= MAX_MEMBERS:
                    carried.not_read = (f"holds more than {MAX_MEMBERS} members, so only the first {MAX_MEMBERS} "
                                        "were looked at")
                    break
                name, low = member.name, member.name.lower()
                names.append(name)
                unpacked += max(member.size, 0)
                if _leads_out(name):
                    out.append(name)
                if member.issym() or member.islnk():
                    links.append(name)
                    if _leads_out(member.linkname) and name not in out:
                        out.append(name)
                elif member.ischr() or member.isblk() or member.isfifo():
                    devices.append(name)
                if not member.isfile():
                    continue
                if low.endswith(SCRIPT_ENDINGS + PROGRAM_ENDINGS):
                    scripts.append(name)
                if low.endswith(ARCHIVE_ENDINGS):
                    nested.append(name)
                if read < MAX_MEMBERS_READ and low.endswith(TEXT_ENDINGS + PATTERN_SCRIPT_ENDINGS):
                    handle = archive.extractfile(member)
                    data = handle.read(MAX_MEMBER_BYTES) if handle is not None else b""
                    read += 1
                    if data:
                        carried.members.append(Member(name, data))
    except _Cut:
        carried.not_read = (f"unpacks to more than {MAX_STREAM_BYTES} bytes, so it was read to that bound and "
                            "what comes after was not looked at")
    except _STREAM_ERRORS as problem:
        if not names:
            carried.not_read = f"starts as a tar archive and cannot be read as one ({type(problem).__name__})"
            return
        carried.not_read = f"could not be read to its end ({type(problem).__name__}), so only its start was looked at"
    if out:
        carried.findings.append(Found(
            "skill.archive", "high",
            f"holds {len(out)} member(s) whose name, or whose link, leads out of the folder it is unpacked in "
            f"({_names(out)}): unpacking it can write over files elsewhere"))
    if links:
        carried.findings.append(Found(
            "skill.archive", "high",
            f"holds {len(links)} member(s) that are links ({_names(links)}): unpacking it can make a path "
            "that leads out of the folder"))
    if devices:
        carried.findings.append(Found(
            "skill.archive", "high",
            f"holds {len(devices)} member(s) that are devices or pipes ({_names(devices)}), which no skill's "
            "files are"))
    if scripts:
        carried.findings.append(Found(
            "skill.archive", "medium",
            f"holds {len(scripts)} script(s) or program(s) ({_names(scripts)}): the skill's text can have "
            "the agent unpack and run them. Those in shell, JavaScript and Python are read for what they "
            "run, the others are not read"))
    if nested:
        carried.findings.append(Found(
            "skill.archive", "medium",
            f"holds {len(nested)} archive(s) within ({_names(nested)}), which this check does not open"))
    if unpacked > BOMB_BYTES and unpacked > BOMB_RATIO * max(size, 1):
        carried.findings.append(Found(
            "skill.archive", "medium",
            f"says it unpacks to {unpacked} bytes from a file of {size}: unpacking it can fill the disk"))


def _read_pdf(path: str, carried: Carried) -> None:
    try:
        with open(path, "rb") as file:
            data = file.read(MAX_PDF_BYTES + 1)
    except OSError as problem:
        carried.not_read = f"could not be read ({type(problem).__name__})"
        return
    if len(data) > MAX_PDF_BYTES:
        carried.not_read = f"is larger than {MAX_PDF_BYTES} bytes, so only its start was searched"
    plain = _PDF_ESCAPE.sub(lambda found: bytes([int(found.group(1), 16)]), data[:MAX_PDF_BYTES])
    if _PDF_SCRIPT.search(plain):
        carried.findings.append(Found(
            "skill.pdf-action", "high",
            "holds a script (/JavaScript): a PDF reader that runs scripts runs it when the file is opened or "
            "a field is used. This check does not read it"))
    if _PDF_LAUNCH.search(plain):
        carried.findings.append(Found(
            "skill.pdf-action", "high",
            "holds an action that starts a program (/Launch): a PDF reader that allows it runs the program the "
            "file names"))
    if _PDF_EMBEDDED.search(plain):
        carried.findings.append(Found(
            "skill.pdf-action", "medium",
            "carries a file inside it (/EmbeddedFile), which this check does not unpack or read"))


def read(path: str) -> Carried | None:
    """What a file holds, when it is an archive or a PDF by its first bytes; None for any other file, and for
    one that cannot be opened to look at its start."""
    try:
        status = os.lstat(path)
        if not stat.S_ISREG(status.st_mode):
            return None
        with open(path, "rb") as file:
            start = file.read(START_BYTES)
    except OSError:
        return None
    form = form_of(start)
    if form is None:
        return None
    carried = Carried(form)
    if status.st_size > MAX_CARRIED_BYTES:
        carried.not_read = f"is larger than {MAX_CARRIED_BYTES} bytes, so it was not opened"
        carried.findings.append(Found(
            "skill.archive" if form != PDF else "skill.pdf-action", "low",
            f"is {status.st_size} bytes, too large for this check to open: what it holds is not known"))
        return carried
    carried.digest = _digest(path)
    if form == ZIP:
        _read_zip(path, carried, status.st_size)
    elif form == PDF:
        _read_pdf(path, carried)
    elif form == TAR:
        _read_tar(path, carried, status.st_size, start)
    else:
        carried.findings.append(Found(
            "skill.archive", "low",
            "is an archive of a kind this check does not open (7z or rar): what it holds is not known. Unpack "
            "it yourself and read what is in it"))
    return carried
