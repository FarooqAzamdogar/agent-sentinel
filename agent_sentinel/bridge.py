"""The stdio bridge that `wrap --bridge` starts behind the proxy for a remote server. Declared here once.

The proxy speaks stdio, and a remote server (an entry with "url" or
"serverUrl") speaks HTTP. `wrap --bridge` turns such an entry into a stdio
entry that starts the npm package mcp-remote, at one exact version, with
npx; wrap then puts the proxy in front of that entry as of any other. This:

    "web": {"type": "http", "url": "https://mcp.example.com/mcp", "headers": {"Authorization": "Bearer xyz"}}

becomes, before the proxy is put in front of it:

    "web": {"type": "stdio", "command": "npx",
            "args": ["-y", "mcp-remote@0.18.1", "https://mcp.example.com/mcp", "--transport", "http-only",
                     "--header", "Authorization:${AGENT_SENTINEL_BRIDGE_HEADER_AUTHORIZATION}"],
            "env": {"AGENT_SENTINEL_BRIDGE": "type=http url headers",
                    "AGENT_SENTINEL_BRIDGE_HEADER_AUTHORIZATION": "Bearer xyz"}}

No HTTP, TLS or sign-in code is in agent-sentinel: the bridge does all of
that, and keeps its tokens in its own folder (~/.mcp-auth). What the proxy
adds is its checks of every message between the client and the bridge.

What the bridge is, and what it is given, is read from mcp-remote's own
pages, on 2026-12-04 and again, for 0.18.1, on 2026-12-15:

    https://registry.npmjs.org/mcp-remote             0.18.1, published 2026-12-08 from GitHub Actions
                                                       with npm provenance; one maintainer (punkpeye).
                                                       0.18.2 and 0.18.3 (2026-12-11) were less than
                                                       seven days old (see VERSION)
    https://raw.githubusercontent.com/punkpeye/mcp-remote/v0.18.1/README.md
        "npx mcp-remote https://example.remote/server --transport sse-only" (the address follows the
        package);
        "Specify the transport strategy with the `--transport` flag": http-first ("(default): Tries HTTP
        transport first, falls back to SSE if HTTP fails with a 404 error"), sse-first, http-only, sse-only;
        "To allow HTTP connections in trusted private networks, add the `--allow-http` flag";
        "--header", "Authorization:${AUTH_HEADER}" with "AUTH_HEADER" in "env", the form it gives because
        "Cursor, Codex-Cli and Claude Desktop (Windows) have a bug where spaces inside `args` aren't
        escaped";
        "`mcp-remote` stores all the credential information inside `~/.mcp-auth`"
    https://github.com/punkpeye/mcp-remote/releases     0.16.7: "expand header environment variables
                                                       before computing serverUrlHash" (mcp-remote itself
                                                       fills in ${NAME} in a --header value)
    https://github.com/advisories/GHSA-6xpm-ggf7-wc3p   CVE-2025-6514, ">= 0.0.5, < 0.1.16" (advisories.py)
    https://github.com/advisories/GHSA-jrvg-vw6c-rp59   CVE-2026-108716, 0.8.0 to 0.14.3, fixed in 0.16.6
                                                       (advisories.py)
    The repository moved from github.com/geelen/mcp-remote, which now leads
    to github.com/punkpeye/mcp-remote; its README names Glen Maddern
    (geelen) as the original author.

What is read with certainty, and so bridged (bridged); anything else is
left alone with a line that says why, never bridged by a guess:

    keys      "type", one of "url" and "serverUrl", and "headers"; no other key (its meaning for a
              stdio entry is not known here)
    type      none (mcp-remote's default, http-first: the client too would try both), "http",
              "streamable-http" or "streamablehttp" (http-only), "sse" (sse-only); no WebSocket
    address   https://, or http:// with wrap's --bridge-allow-http (mcp-remote's --allow-http); only
              the characters of RFC 3986 apart from "$" (a client may fill in ${...} itself); no user
              name, password or token in it, since the address is on the bridge's command line,
              which every process of the user can read; on Windows none of the characters cmd.exe
              reads ("&", "%", "!"), because npx is a batch file there and the proxy refuses to pass
              such an argument to one (mcp_proxy._unsafe_for_batch_file)
    headers   names of letters, digits and "-", values without control characters or ${...}; each
              value is moved into the entry's "env" and the bridge is given the reference, never the
              secret. Only for Claude Desktop and Cursor, for which mcp-remote's README shows that form:
              Claude Code fills in ${NAME} in "args" itself, from its own environment, and of VS Code
              and Windsurf it is not known here whether they do

The variable AGENT_SENTINEL_BRIDGE (MARKER) says that wrap --bridge wrote
the entry, and how the remote entry was written: its keys in order, and the
type's spelling. `unwrap` reads it, the bridge's command line and "env",
and gives back the remote entry exactly as it was (unbridged); an entry that
was changed since is unwrapped as any wrapped entry is, to its command. So,
as for every wrapped entry, no record of the original is kept anywhere but
in the entry itself. wrap gives back nothing it could not give back
exactly: it checks the round trip before it writes (bridged).

doctor and clients call an entry with the marker "bridged" (protected,
through the bridge) only when its command is the bridge's, pinned to an
exact version that no entry of advisories.py counts (state_of); otherwise
it is not protected, and they say why. An entry without the marker that
starts mcp-remote behind the proxy (written by hand) is judged as before
0.9.0, as any wrapped server is.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from . import launch
from .leaks import find_secrets
from .server_env import looks_secret
from .textutil import printable
from .wrapping import REMOTE_KEYS, WrapError, command_line

# The bridge: the npm package, its exact version, and how it is started. The rule for the version: the newest
# release that is at least seven days old on the day it is set and that no entry of advisories.py counts, so that
# a bad or hijacked release has time to be noticed before it is pinned (tests/test_bridge.py holds it against the
# advisories). Set on 2026-12-15: 0.18.1, published 2026-12-08 (before: 0.17.1, set on 2026-12-04).
PACKAGE = "mcp-remote"
VERSION = "0.18.1"
SPEC = f"{PACKAGE}@{VERSION}"
RUNNER = ("npx", "-y")
# mcp-remote's options (its README at VERSION).
TRANSPORT_OPTION = "--transport"
ALLOW_HTTP_OPTION = "--allow-http"
HEADER_OPTION = "--header"
DEFAULT_TRANSPORT = "http-first"  # mcp-remote's own default, written out: the entry named no transport
TRANSPORT_VALUES = ("http-first", "sse-first", "http-only", "sse-only")
# An entry's "type" (lowercase) and the transport the bridge is told to use for it.
TRANSPORTS = {"http": "http-only", "streamable-http": "http-only", "streamablehttp": "http-only", "sse": "sse-only"}

# The variables wrap --bridge writes into the entry's "env": the marker, and one per header.
MARKER = "AGENT_SENTINEL_BRIDGE"
HEADER_VARIABLE = MARKER + "_HEADER_"
# The keys of a remote entry that wrap --bridge reads, and the clients for which it moves headers into "env".
BRIDGED_KEYS = ("type", *REMOTE_KEYS, "headers")
HEADER_CLIENTS = frozenset({"claude-desktop", "cursor"})

MAX_ADDRESS_CHARS = 2048
MAX_HEADERS = 16
MAX_HEADER_VALUE_CHARS = 8192
MAX_MARKER_CHARS = 128
# The words of the bridge's command: npx -y SPEC ADDRESS --transport T [--allow-http] [--header H]...
MAX_COMMAND_WORDS = len(RUNNER) + 2 + 2 + 1 + 2 * MAX_HEADERS

# The characters of an address taken: those of RFC 3986, apart from "$" (Claude Code and others fill in ${...}).
_ADDRESS = re.compile(r"[A-Za-z0-9._~:/?#\[\]@!&'()*+,;=%-]+")
_HEADER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}")
_HEADER_WORD = re.compile(r"(?P<name>[A-Za-z0-9][A-Za-z0-9-]{0,63}):\$\{(?P<variable>[A-Z0-9_]{1,128})\}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_TYPE_WORD = re.compile(r"type=(?P<value>[A-Za-z][A-Za-z-]{0,31})")
# What cmd.exe reads in an argument of a batch file (as mcp_proxy._CMD_SPECIAL; the address allows only these).
_CMD_READS = frozenset("&%!")


@dataclass(frozen=True)
class BridgeCommand:
    """The bridge's command line, read back: what wrap --bridge wrote, with the version as it is now."""

    spec: str  # "mcp-remote@0.18.1" as written
    address: str
    transport: str
    allow_http: bool
    headers: list[tuple[str, str]] = field(default_factory=list)  # (header name, variable), in order


@dataclass(frozen=True)
class Bridge:
    """What doctor and clients say of an entry that wrap --bridge wrote (state_of)."""

    spec: str  # as written (printable)
    version: str | None  # the exact version, when the entry pins one
    address: str  # printable, with any credential masked; "" when it cannot be read
    problem: str | None  # why it is NOT protected, or None

    def protected_text(self) -> str:
        """The [ok] line of doctor and clients."""
        return (f"protected, through the bridge {PACKAGE} {self.version}: {self.address} (the proxy checks every "
                f"message; TLS and sign-in are the bridge's)")


# ---- the command line ------------------------------------------------------------------------------------

def header_variable(name: str) -> str:
    """The variable of the entry's "env" that holds a header's value: Authorization -> ..._HEADER_AUTHORIZATION."""
    return HEADER_VARIABLE + name.upper().replace("-", "_")


def command(address: str, transport: str, allow_http: bool = False,
            headers: list[tuple[str, str]] | None = None) -> list[str]:
    """The bridge's command line: npx -y mcp-remote@VERSION ADDRESS --transport T [--allow-http] [--header H]...

    `headers` are (name, variable) pairs: each is given as the reference
    NAME:${VARIABLE}, which mcp-remote fills in from its environment, never
    as the value. The same words on every system: the proxy starts them
    without a shell.
    """
    words = [*RUNNER, SPEC, address, TRANSPORT_OPTION, transport]
    if allow_http:
        words.append(ALLOW_HTTP_OPTION)
    for name, variable in headers or []:
        words += [HEADER_OPTION, f"{name}:${{{variable}}}"]
    return words


def read_command(words: list[str]) -> BridgeCommand:
    """The bridge's command line as wrap --bridge writes it, at whatever version it names now.

    WrapError, saying where it differs, for any other command: npx -y, then
    mcp-remote (at a version or not), the address, --transport and its
    value, --allow-http or not, and each --header as NAME:${VARIABLE} with
    the variable its name gives.
    """
    if not words or len(words) > MAX_COMMAND_WORDS:
        raise WrapError("its server command is not the bridge's (it has too many words)")
    if launch.program_name(words[0]) != RUNNER[0] or words[1:2] != list(RUNNER[1:]):
        raise WrapError(f"its server command does not start with {' '.join(RUNNER)}")
    spec = words[2] if len(words) > 2 else ""
    if spec != PACKAGE and not spec.startswith(PACKAGE + "@"):
        raise WrapError(f"its server command does not run {PACKAGE}")
    address = words[3] if len(words) > 3 else ""
    if _scheme(address) not in ("https", "http"):
        raise WrapError(f"its server command does not give {PACKAGE} an https:// or http:// address first")
    if words[4:5] != [TRANSPORT_OPTION] or len(words) < 6 or words[5] not in TRANSPORT_VALUES:
        raise WrapError(f"its server command does not give {PACKAGE} one of its transports after the address")
    index = 6
    allow_http = words[index:index + 1] == [ALLOW_HTTP_OPTION]
    index += allow_http
    headers = []
    while index < len(words):
        found = _HEADER_WORD.fullmatch(words[index + 1]) if index + 1 < len(words) else None
        if words[index] != HEADER_OPTION or found is None or found["variable"] != header_variable(found["name"]):
            raise WrapError(f"its server command has {printable(words[index], limit=40)!r} where only "
                            f"{HEADER_OPTION} NAME:${{{HEADER_VARIABLE}NAME}} may follow")
        headers.append((found["name"], found["variable"]))
        index += 2
    return BridgeCommand(spec, address, words[5], allow_http, headers)


def _scheme(address: str) -> str:
    """The scheme of an address, lowercase ("" when it has none that can be read)."""
    try:
        return urlsplit(address[:MAX_ADDRESS_CHARS]).scheme.lower()
    except ValueError:
        return ""


# ---- bridging a remote entry, and giving it back -------------------------------------------------------------

def bridged(entry: Any, client: str | None, allow_http: bool = False, platform: str | None = None) -> dict[str, Any]:
    """The stdio entry that starts the bridge for a remote entry (before the proxy is put in front of it).

    WrapError, with the reason, for an entry that is not read with
    certainty (see the module docstring), and for one that unbridged would
    not give back exactly. `client` decides whether headers can be moved
    into "env" (HEADER_CLIENTS); `allow_http` is wrap's --bridge-allow-http;
    `platform` is the system the entry is judged for (this one by default).
    """
    if not isinstance(entry, dict):
        raise WrapError("it is not an object")
    for key in entry:
        if key not in BRIDGED_KEYS:
            raise WrapError(f"it has the key {printable(key, limit=60)!r}, which wrap --bridge does not carry over: "
                            "only \"type\", \"url\" (or \"serverUrl\") and \"headers\" are read with certainty")
    addresses = [key for key in REMOTE_KEYS if key in entry]
    if len(addresses) != 1:
        raise WrapError("it has both \"url\" and \"serverUrl\"" if addresses else "it has no \"url\"")
    address = entry[addresses[0]]
    if not isinstance(address, str):
        raise WrapError(f"its \"{addresses[0]}\" is not text")
    transport = _transport(entry)
    problem = address_problem(address, allow_http, platform)
    if problem:
        raise WrapError(problem)
    headers = _headers(entry, client)
    env = {MARKER: " ".join(f"type={entry['type']}" if key == "type" else key for key in entry)}
    env.update((variable, entry["headers"][name]) for name, variable in headers)
    words = command(address, transport, allow_http=_scheme(address) == "http", headers=headers)
    new: dict[str, Any] = {"type": "stdio"} if "type" in entry else {}
    new.update({"command": words[0], "args": words[1:], "env": env})
    try:
        back = unbridged(new)
    except WrapError as exc:
        raise WrapError(f"unwrap could not give it back as it is ({exc})") from exc
    if list(back.items()) != list(entry.items()):
        raise WrapError("unwrap could not give it back exactly as it is")
    return new


def _transport(entry: dict[str, Any]) -> str:
    """The bridge's --transport for the entry's "type" (none: mcp-remote's default). WrapError for any other."""
    if "type" not in entry:
        return DEFAULT_TRANSPORT
    kind = entry["type"]
    if not isinstance(kind, str) or kind.lower() not in TRANSPORTS or not _TYPE_WORD.fullmatch(f"type={kind}"):
        shown = printable(kind, limit=40) if isinstance(kind, str) else "not text"
        raise WrapError(f"its \"type\" is {shown!r}: {PACKAGE} documents Streamable HTTP and SSE only "
                        "(\"http\", \"streamable-http\", \"sse\")")
    return TRANSPORTS[kind.lower()]


def address_problem(address: str, allow_http: bool = False, platform: str | None = None) -> str | None:
    """Why an address is not bridged, as wrap says it, or None. Nothing is looked up.

    `allow_http`: wrap's --bridge-allow-http. `platform`: the system the
    entry is judged for (on Windows npx is a batch file, npx.cmd).
    """
    if not address or len(address) > MAX_ADDRESS_CHARS:
        return f"its address is empty or longer than {MAX_ADDRESS_CHARS} characters"
    if not _ADDRESS.fullmatch(address):
        return ("its address has a character outside those of a plain web address (a space, a quote, \"$\", which "
                "a client may fill in itself, or a letter that is not ASCII: write it percent-encoded)")
    try:
        parts = urlsplit(address)
        parts.port  # noqa: B018  (a port that is not a number raises here)
    except ValueError:
        return "its address cannot be read as a web address"
    scheme = parts.scheme.lower()
    if scheme not in ("https", "http") or not parts.hostname:
        return "its address is not an https:// address with a host"
    if scheme == "http" and not allow_http:
        return (f"its address is http://, not https://: the bridge would send everything, sign-in tokens too, "
                f"unencrypted. {PACKAGE} takes such an address only with its {ALLOW_HTTP_OPTION}, which wrap passes "
                "only with --bridge-allow-http (for a network where nobody else can read the traffic)")
    if "@" in parts.netloc or launch.without_address_credentials(address) != address:
        return ("its address holds a user name, password or token before the host: the address is on the bridge's "
                "command line, which every program you run can read")
    secret = [name for name, _ in parse_qsl(parts.query, keep_blank_values=True) if looks_secret(name)]
    if secret or find_secrets(address):
        return ("its address holds what looks like a secret" + (f" (the parameter {printable(secret[0], limit=40)!r})"
                                                                 if secret else "")
                + ": the address is on the bridge's command line, which every program you run can read")
    if (platform or sys.platform) == "win32" and _CMD_READS & set(address):
        found = sorted(_CMD_READS & set(address))[0]
        return (f"its address holds {found!r}, which cmd.exe would change: on Windows npx is a batch file "
                "(npx.cmd), and the proxy refuses to pass such an argument to one")
    return None


def _headers(entry: dict[str, Any], client: str | None) -> list[tuple[str, str]]:
    """(name, variable) for each header of the entry, in order. WrapError for headers that cannot be moved."""
    headers = entry.get("headers", {})
    if not isinstance(headers, dict):
        raise WrapError("its \"headers\" is not an object")
    if not headers:
        return []
    if client not in HEADER_CLIENTS:
        why = ("Claude Code fills in ${NAME} in \"args\" itself, from its own environment" if client == "claude-code"
               else "it is not known here whether this client fills in ${NAME} in \"args\" itself")
        raise WrapError(f"it has \"headers\", which the bridge gets only as ${{NAME}} references in its arguments, "
                        f"filled in from \"env\" (mcp-remote's README shows that for Claude Desktop and Cursor); {why}")
    if len(headers) > MAX_HEADERS:
        raise WrapError(f"it has more than {MAX_HEADERS} headers")
    found, seen = [], set()
    for name, value in headers.items():
        shown = printable(name, limit=60)
        if not _HEADER_NAME.fullmatch(name):
            raise WrapError(f"its header {shown!r} has a name of other characters than letters, digits and \"-\"")
        if not isinstance(value, str) or len(value) > MAX_HEADER_VALUE_CHARS or _CONTROL.search(value):
            raise WrapError(f"its header {shown!r} is not text of at most {MAX_HEADER_VALUE_CHARS} characters "
                            "without control characters")
        if "${" in value:
            raise WrapError(f"its header {shown!r} holds a ${{...}} reference the client fills in; whether it fills "
                            "it in the same way in \"env\" is not known here")
        variable = header_variable(name)
        if variable in seen:
            raise WrapError(f"two of its headers are named {shown!r} but for letter case")
        seen.add(variable)
        found.append((name, variable))
    return found


def marked(entry: Any) -> bool:
    """Whether wrap --bridge wrote the entry: its "env" holds MARKER."""
    env = entry.get("env") if isinstance(entry, dict) else None
    return isinstance(env, dict) and MARKER in env


def unbridged(entry: Any) -> dict[str, Any]:
    """The remote entry a stdio entry of wrap --bridge was made from, exactly as it was (keys in their order).

    WrapError, saying what differs, when the entry is not one wrap --bridge
    wrote, or was changed since: its keys, the marker, the bridge's command
    line or the variables of "env" are not what bridged writes.
    """
    keys, kind = _marker(entry)
    expected = (["type"] if kind is not None else []) + ["command", "args", "env"]
    if list(entry) != expected or (kind is not None and entry["type"] != "stdio"):
        raise WrapError("its keys are not those wrap --bridge wrote")
    words = command_line(entry)
    found = read_command(words or [])
    wanted = TRANSPORTS.get(kind.lower(), "") if kind is not None else DEFAULT_TRANSPORT
    if found.transport != wanted:
        raise WrapError(f"its bridge is given another transport than its \"type\" says ({found.transport})")
    if found.allow_http != (_scheme(found.address) == "http"):
        raise WrapError(f"{ALLOW_HTTP_OPTION} is given to an address that is not http://, or not to one that is")
    env = entry["env"]
    variables = [variable for _, variable in found.headers]
    if sorted(env) != sorted([MARKER, *variables]) or not all(isinstance(env[name], str) for name in variables):
        raise WrapError("its \"env\" does not hold exactly the marker and one value for each header")
    if found.headers and "headers" not in keys:
        raise WrapError("its bridge is given headers, and the entry had none")
    original: dict[str, Any] = {}
    for key in keys:
        if key == "type":
            original["type"] = kind
        elif key == "headers":
            original["headers"] = {name: env[variable] for name, variable in found.headers}
        else:
            original[key] = found.address
    return original


def _marker(entry: Any) -> tuple[list[str], str | None]:
    """The keys of the remote entry, in order, and its type's spelling, from the marker. WrapError if unreadable."""
    value = entry.get("env", {}).get(MARKER) if marked(entry) else None
    if not isinstance(value, str) or len(value) > MAX_MARKER_CHARS:
        raise WrapError(f"its \"env\" has no {MARKER} that wrap --bridge wrote")
    keys: list[str] = []
    kind = None
    for word in value.split(" "):
        typed = _TYPE_WORD.fullmatch(word)
        key = "type" if typed else word
        if key not in BRIDGED_KEYS or key in keys:
            raise WrapError(f"its {MARKER} is not what wrap --bridge wrote")
        keys.append(key)
        kind = typed["value"] if typed else kind
    if sum(key in REMOTE_KEYS for key in keys) != 1:
        raise WrapError(f"its {MARKER} is not what wrap --bridge wrote")
    return keys, kind


# ---- what doctor and clients say -----------------------------------------------------------------------------

def state_of(entry: Any, server: list[str]) -> Bridge | None:
    """What an entry that wrap --bridge wrote is (None for any other entry): `server` is the command after the
    proxy's "--". Protected, through the bridge, only when that command is the bridge's, at an exact version
    that no entry of advisories.py counts (launch.advisory_findings, as doctor's launch lines read it)."""
    if not marked(entry):
        return None
    try:
        found = read_command(server)
    except WrapError as exc:
        return Bridge(printable(PACKAGE), None, "", (
            f"the entry was bridged by wrap --bridge ({MARKER} is in its \"env\"), but {exc}, so it is not the "
            "bridge that was checked. Unwrap it, then wrap it again with --bridge"))
    address = printable(launch.masked(found.address[:launch.MAX_QUOTED_CHARS]), limit=200)
    ref = launch.runner_package(server)
    spec = printable(found.spec, limit=80)
    if ref is None or ref.version is None:
        return Bridge(spec, None, address, (
            f"the remote server {address} is behind the bridge {spec}, which is not pinned to an exact version: npx "
            f"fetches whatever release is newest, unchecked. Pin it ({SPEC}), or unwrap it and wrap it again with "
            "--bridge"))
    findings = launch.advisory_findings(ref)
    if findings:
        return Bridge(spec, ref.version, address, (
            f"the remote server {address} is behind the bridge {spec}, which has a known advisory: {findings[0][1]}. "
            f"Unwrap it, then wrap it again with --bridge ({SPEC})"))
    return Bridge(spec, ref.version, address, None)
