"""What the proxy knows about MCP message shapes, across the protocol's revisions.

MCP has two eras (see "Versioning and Compatibility" in the 2026-07-28 revision):

* Legacy revisions, 2024-11-05 to 2025-11-25, open a session with an
  `initialize` handshake. The server may send the client requests of its own
  (sampling, elicitation, roots) at any time.
* The modern revision, 2026-07-28, has no handshake. Every request names its
  protocol version and the client's capabilities in `params._meta`, every
  result says what kind of result it is in `resultType`, and a server that
  needs something from the client asks for it inside its reply: an
  "input_required" result holding `inputRequests` (a "multi round-trip
  request", MRTR). The client then sends the request again with its
  `inputResponses`. On stdio a modern server must never send a request of its own.

Besides the eras, this module holds the rules the specification sets for
parts of a message that both eras share: icons (2025-11-25) and tool names
(SEP-986), with a way to tell when two names look alike.

The functions here are pure and know nothing about the policy. Each looks at
one message, or one part of one, and either returns what the proxy may
forward or raises ShapeError with a reason for the operator. mcp_proxy.py
decides what to do about it. Every limit below bounds something that a
hostile peer controls.

METHODS is the closed table of the methods and notifications each revision
defines, by sender. The proxy refuses a request or notification that is not
in the table of the session's revision (in_method_table), and removes from
the capabilities each side declares whatever it does not implement
(minimised_capabilities), every extension among them.

COVERAGE, at the end, is the table of what the proxy does with each kind of
message in both eras, written by hand for the documentation; a test checks
that every method the proxy's code names has a row in it, and that it and
METHODS name the same methods.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Collection
from typing import Any, NamedTuple

from .matchers import read_url
from .templates import is_local_host_name
from .textutil import printable

JsonObject = dict[str, Any]

# ---- protocol versions ----------------------------------------------------------

# The revisions this proxy was built for. A revision it does not know may add
# message kinds that would pass through unpoliced, so they are not let through.
LEGACY_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
MODERN_VERSIONS = ("2026-07-28",)
SUPPORTED_VERSIONS = LEGACY_VERSIONS + MODERN_VERSIONS
# What an `initialize` asking for a version it cannot have is changed to.
NEWEST_LEGACY_VERSION = LEGACY_VERSIONS[-1]

# The `_meta` keys a 2026-07-28 request carries.
PROTOCOL_VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
CLIENT_CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities"
# What a request's `_meta` may ask of the server while the request waits (request_scope): log messages at
# a level (2026-07-28: notifications/message is request-scoped), and progress reported under a token.
LOG_LEVEL_KEY = "io.modelcontextprotocol/logLevel"
PROGRESS_TOKEN_KEY = "progressToken"

# ---- methods ------------------------------------------------------------------------

INITIALIZE = "initialize"  # legacy: opens the session
SERVER_DISCOVER = "server/discover"  # 2026-07-28: what the server supports
SUBSCRIPTIONS_LISTEN = "subscriptions/listen"  # 2026-07-28: replaces resources/subscribe
# Methods of the tasks feature (tasks/get, tasks/result, tasks/update, tasks/cancel, tasks/list).
TASKS_METHOD_PREFIX = "tasks/"

# ---- JSON-RPC error codes ---------------------------------------------------------

INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
UNSUPPORTED_PROTOCOL_VERSION = -32022  # defined by 2026-07-28; clients retry with a listed version

# ---- results ----------------------------------------------------------------------

RESULT_COMPLETE = "complete"
RESULT_INPUT_REQUIRED = "input_required"
# Defined by the tasks extension. Tasks are not supported by the proxy: a task's
# result arrives later, through other methods, where it cannot be tied to its tool.
RESULT_TASK = "task"

# The client requests whose reply may ask for input (MRTR), and what it may ask for.
INPUT_METHODS = ("tools/call", "prompts/get", "resources/read")
INPUT_REQUEST_METHODS = ("elicitation/create", "sampling/createMessage", "roots/list")

# ---- capabilities -----------------------------------------------------------------

# A client capability, and the server request it lets the server make.
CAPABILITY_METHODS = {
    "sampling": "sampling/createMessage",
    "elicitation": "elicitation/create",
    "roots": "roots/list",
}
# Tasks: a capability of their own in 2025-11-25, an extension in 2026-07-28.
TASKS_CAPABILITY = "tasks"
TASKS_EXTENSION = "io.modelcontextprotocol/tasks"
# Who sends a message. Also the `sender` of a COVERAGE row.
CLIENT = "client"
SERVER = "server"
# The capabilities each side may declare that the proxy handles: those of the core, in every revision it
# knows. Any other (`experimental`, the 2025-11-25 `tasks`, one a later revision adds) is removed from what
# the other side is told, so that neither side takes for agreed what the proxy would not check.
CLIENT_CAPABILITIES = ("roots", "sampling", "elicitation")
SERVER_CAPABILITIES = ("logging", "completions", "prompts", "resources", "tools")
# Where both sides declare extensions ("{vendor-prefix}/{extension-name}": settings), from 2025-11-25 on.
EXTENSIONS_CAPABILITY = "extensions"
# The extensions the proxy implements: none. Skills, Events, Tasks, MCP Apps and every other one are
# removed from both sides' capabilities, and their methods are outside the method table (METHODS).
IMPLEMENTED_EXTENSIONS: frozenset[str] = frozenset()
# The Files extension (experimental, for 2026-07-28 and later): a tool marks a file argument with the keyword
# "x-mcp-file" in its inputSchema, a result of resultType "upload_required" names addresses the client uploads
# to, and a completed result lists downloads in its _meta under the extension's identifier. Unless the
# operator allows it (--allow-extension), the proxy removes the extension from both sides' capabilities, the
# downloads from every result (proxy._clean_metadata), refuses upload_required as a resultType it does not
# know, and reports a tool whose schema uses the keyword. Read from "Exploring File Uploads and Downloads in
# MCP" (https://blog.modelcontextprotocol.io/posts/exploring-file-uploads-and-downloads-in-mcp/, 2026-11-10).
FILES_EXTENSION = "io.modelcontextprotocol/files"
# MCP Apps (SEP-1865): a tool names, in its _meta, a ui:// resource the client renders as an interactive page
# for it ("ui", with "resourceUri"; earlier "ui/resourceUri"), as the OpenAI Apps SDK did before it with
# "openai/outputTemplate". Unless --allow-extension names the extension, the proxy removes these keys from
# each listed tool (proxy._clean_ui_metadata), as the extension was removed from the capabilities.
APPS_EXTENSION = "io.modelcontextprotocol/ui"
APPS_META_KEYS = ("ui", "ui/resourceUri", "openai/outputTemplate")
FILE_ARGUMENT_KEYWORD = "x-mcp-file"
MAX_FILE_ARGUMENT_NODES = 100_000  # objects and lists of one schema read for FILE_ARGUMENT_KEYWORD
MAX_FILE_ARGUMENTS_SHOWN = 4

# ---- subscriptions/listen -----------------------------------------------------------

SUBSCRIPTION_FLAGS = ("toolsListChanged", "promptsListChanged", "resourcesListChanged")
RESOURCE_SUBSCRIPTIONS = "resourceSubscriptions"

# ---- limits -------------------------------------------------------------------------

MAX_KEY_CHARS = 256  # keys of inputRequests and inputResponses: the same limit as names and ids
MAX_PROGRESS_TOKEN_CHARS = 256  # a progress token in text that the proxy remembers while its request waits
MAX_INPUT_ENTRIES = 32  # entries in one inputRequests or inputResponses map
MAX_REQUEST_STATE_CHARS = 64 * 1024  # the server's opaque state, echoed back by the client
MAX_SUBSCRIBED_URIS = 256  # resource URIs in one subscriptions/listen request
MAX_SUPPORTED_VERSIONS = 64  # entries in a server/discover reply's supportedVersions
MAX_VERSION_CHARS = 64  # a protocol version as the proxy echoes it back in an error
MAX_METHOD_CHARS = 128  # a method or an extension the operator lets through (proxy --allow-method, --allow-extension)
MAX_EXTRA_NAMES = 32  # how many of each the operator may name


class ShapeError(ValueError):
    """A message, or part of one, whose shape the proxy cannot check. The text is for the operator."""


def _shown(value: Any, limit: int = 60) -> str:
    """Peer-chosen text, shortened and made safe for a reason that reaches stderr and the audit log."""
    return printable(value, limit=limit)


def _is_key(value: Any) -> bool:
    return isinstance(value, str) and 0 < len(value) <= MAX_KEY_CHARS


# ---- reading a client request ---------------------------------------------------------

def requested_version(message: JsonObject) -> str | None:
    """The protocol version a request names in params._meta, or None if it names none (legacy).

    Raises ShapeError when `_meta` is not an object or the version is not text.
    """
    params = message.get("params")
    if not isinstance(params, dict) or "_meta" not in params:
        return None
    meta = params["_meta"]
    if not isinstance(meta, dict):
        raise ShapeError("params._meta must be an object")
    if PROTOCOL_VERSION_KEY not in meta:
        return None
    version = meta[PROTOCOL_VERSION_KEY]
    if not isinstance(version, str):
        raise ShapeError("the protocol version in params._meta must be text")
    return version


def unsupported_version_error(msg_id: Any, requested: str) -> JsonObject:
    """The UnsupportedProtocolVersionError a 2026-07-28 server sends for a version it does not support.

    The code, message and data are those the specification defines, so that
    a client recognises the error and retries with a listed version.
    """
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {
            "code": UNSUPPORTED_PROTOCOL_VERSION,
            "message": "Unsupported protocol version",
            "data": {"supported": list(MODERN_VERSIONS), "requested": requested[:MAX_VERSION_CHARS]},
        },
    }


def minimised_capabilities(
    capabilities: Any, blocked_methods: Collection[str] = (), sender: str = CLIENT,
    extra_extensions: Collection[str] = (), keep_unimplemented: bool = False,
) -> JsonObject:
    """A copy of the capabilities `sender` declares, without what the other side must not be told.

    Kept: the capabilities of the core that the proxy handles
    (CLIENT_CAPABILITIES or SERVER_CAPABILITIES), less a client capability
    whose server request is in `blocked_methods` (sampling for
    "sampling/createMessage", and so on); and of `extensions`, the
    extensions the proxy implements (none) and those in `extra_extensions`
    (proxy --allow-extension). Everything else is removed: `experimental`,
    tasks (the 2025-11-25 capability and the 2026-07-28 extension), every
    other extension, and any capability the proxy does not know. A peer
    that is not told of an extension does not use it, so its methods, which
    the proxy would refuse (in_method_table), are never sent by a peer that
    keeps to the protocol.

    keep_unimplemented: remove only tasks and the blocked capabilities, as
    before 0.7.0 (for monitor mode, which reports and changes nothing).

    The given object is not changed. ShapeError when it, or its
    `extensions`, is not an object.
    """
    if not isinstance(capabilities, dict):
        raise ShapeError("capabilities must be an object")
    known = (*_known_capabilities(sender), EXTENSIONS_CAPABILITY)
    kept: JsonObject = {}
    for name, value in capabilities.items():
        blocked = name in CAPABILITY_METHODS and CAPABILITY_METHODS[name] in blocked_methods
        if name != TASKS_CAPABILITY and not blocked and (keep_unimplemented or name in known):
            kept[name] = value
    if EXTENSIONS_CAPABILITY in kept:
        extensions = kept[EXTENSIONS_CAPABILITY]
        if not isinstance(extensions, dict):
            raise ShapeError("capabilities.extensions must be an object")
        kept[EXTENSIONS_CAPABILITY] = {
            name: value for name, value in extensions.items()
            if name != TASKS_EXTENSION and (keep_unimplemented or _extension_kept(name, extra_extensions))
        }
    return kept


def unimplemented_capabilities(capabilities: Any, sender: str, extra_extensions: Collection[str] = ()) -> list[str]:
    """What `sender` declares that the proxy does not implement, as minimised_capabilities removes it.

    A capability by its name, an extension as "extensions: <identifier>", in
    the order they were declared. The names are the peer's own text: make
    them printable, and show only some of a long list.
    """
    if not isinstance(capabilities, dict):
        return []
    known = (*_known_capabilities(sender), EXTENSIONS_CAPABILITY)
    found = [name for name in capabilities if name not in known]
    extensions = capabilities.get(EXTENSIONS_CAPABILITY)
    if isinstance(extensions, dict):
        found.extend(
            f"{EXTENSIONS_CAPABILITY}: {name}" for name in extensions if not _extension_kept(name, extra_extensions)
        )
    return found


def _known_capabilities(sender: str) -> tuple[str, ...]:
    return CLIENT_CAPABILITIES if sender == CLIENT else SERVER_CAPABILITIES


def _extension_kept(name: str, extra_extensions: Collection[str]) -> bool:
    return name != TASKS_EXTENSION and (name in IMPLEMENTED_EXTENSIONS or name in extra_extensions)


def check_retry_params(params: JsonObject) -> None:
    """Check the parts of a request that answer an earlier input_required reply.

    inputResponses must map at most MAX_INPUT_ENTRIES names to objects (the
    client's answers); requestState must be text of at most
    MAX_REQUEST_STATE_CHARS. What the answers say is checked by the caller.
    """
    if "inputResponses" in params:
        responses = params["inputResponses"]
        if not isinstance(responses, dict):
            raise ShapeError("inputResponses must be an object")
        if len(responses) > MAX_INPUT_ENTRIES:
            raise ShapeError(f"inputResponses has {len(responses)} entries; at most {MAX_INPUT_ENTRIES} are accepted")
        for key, answer in responses.items():
            if not _is_key(key):
                raise ShapeError(f"an inputResponses key must be text of 1 to {MAX_KEY_CHARS} characters")
            if not isinstance(answer, dict):
                raise ShapeError(f"inputResponses['{_shown(key)}'] must be an object")
    if "requestState" in params:
        _check_request_state(params["requestState"])


def progress_token_key(value: Any) -> tuple[str, str | int] | None:
    """A progress token as the proxy compares it: ("text", token) or ("number", token); None for anything else.

    MCP's progress tokens are text or whole numbers. The kind is part of the
    key, so that "1", 1, 1.0 and true are told apart as JSON tells them apart
    (in Python 1 == 1.0 == True). Text longer than MAX_PROGRESS_TOKEN_CHARS
    is not remembered, so no progress can be matched to it.
    """
    if isinstance(value, str):
        return ("text", value) if len(value) <= MAX_PROGRESS_TOKEN_CHARS else None
    if isinstance(value, int) and not isinstance(value, bool):
        return ("number", value)
    return None


def request_scope(message: JsonObject) -> tuple[tuple[str, str | int] | None, bool]:
    """What a client request lets the server send while it waits: (its progress token's key, whether it asks for logs).

    The progress token is params._meta.progressToken (progress_token_key;
    None without one). Logs are asked for by io.modelcontextprotocol/logLevel
    in params._meta (2026-07-28), whatever its value: the server answers a
    level it does not know with an error. A subscriptions/listen request
    never asks for them, because the revision forbids log messages on its
    stream. Nothing is checked here that the request's other checks refuse.
    """
    params = message.get("params")
    meta = params.get("_meta") if isinstance(params, dict) else None
    if not isinstance(meta, dict):
        return None, False
    token = progress_token_key(meta[PROGRESS_TOKEN_KEY]) if PROGRESS_TOKEN_KEY in meta else None
    return token, LOG_LEVEL_KEY in meta and message.get("method") != SUBSCRIPTIONS_LISTEN


# A W3C Trace Context "traceparent" (www.w3.org/TR/trace-context): version, trace-id, parent-id and flags, each
# in lowercase hex, 55 characters in all ("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"). A client may
# put one in a request's params._meta; the proxy records it on the request's audit records (the "trace" field)
# and changes nothing in the message. Version "ff" and an id of zeros are not valid; a later version may add
# fields after a "-", and then the first 55 characters are what is kept.
TRACEPARENT_KEY = "traceparent"
TRACEPARENT_CHARS = 55
_TRACEPARENT = re.compile(r"([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}")
MAX_TRACEPARENT_CHARS = 512  # of a traceparent that is looked at; a longer one is not recorded


def traceparent(message: Any) -> str | None:
    """The W3C traceparent a message carries in params._meta, as text of TRACEPARENT_CHARS characters; None when
    it has none, or one that is not in the W3C form (which is then simply not recorded)."""
    params = message.get("params") if isinstance(message, dict) else None
    meta = params.get("_meta") if isinstance(params, dict) else None
    value = meta.get(TRACEPARENT_KEY) if isinstance(meta, dict) else None
    if not isinstance(value, str) or len(value) > MAX_TRACEPARENT_CHARS:
        return None
    found = _TRACEPARENT.match(value)
    if found is None or found.group(1) == "ff" or set(found.group(2)) == {"0"} or set(found.group(3)) == {"0"}:
        return None
    rest = value[TRACEPARENT_CHARS:]
    if rest and (found.group(1) == "00" or not rest.startswith("-")):
        return None
    return value[:TRACEPARENT_CHARS]


def _check_request_state(state: Any) -> None:
    # Opaque to the client, which must echo it unchanged: only its type and size are checked.
    if not isinstance(state, str):
        raise ShapeError("requestState must be text")
    if len(state) > MAX_REQUEST_STATE_CHARS:
        raise ShapeError(f"requestState has {len(state)} characters; at most {MAX_REQUEST_STATE_CHARS} are accepted")


def subscribed_uris(params: Any) -> list[str]:
    """The resource URIs a subscriptions/listen request subscribes to, each once.

    The request's `notifications` object may hold only the filters the
    2026-07-28 revision defines: the three list-changed flags (true or false)
    and `resourceSubscriptions`, a list of at most MAX_SUBSCRIBED_URIS URIs.
    Anything else is refused, because the proxy cannot tell what it would let
    the server send.
    """
    if not isinstance(params, dict):
        raise ShapeError("params must be an object")
    notifications = params.get("notifications")
    if not isinstance(notifications, dict):
        raise ShapeError("params.notifications must be an object")
    for name, value in notifications.items():
        if name in SUBSCRIPTION_FLAGS:
            if not isinstance(value, bool):
                raise ShapeError(f"notifications.{name} must be true or false")
        elif name != RESOURCE_SUBSCRIPTIONS:
            raise ShapeError(f"unknown subscription type '{_shown(name)}'")
    uris = notifications.get(RESOURCE_SUBSCRIPTIONS, [])
    if not isinstance(uris, list):
        raise ShapeError(f"notifications.{RESOURCE_SUBSCRIPTIONS} must be a list")
    if len(uris) > MAX_SUBSCRIBED_URIS:
        raise ShapeError(f"{len(uris)} resource subscriptions; at most {MAX_SUBSCRIBED_URIS} are accepted")
    if not all(isinstance(uri, str) and uri for uri in uris):
        raise ShapeError("each resource subscription must be a URI")
    return list(dict.fromkeys(uris))


def client_reply_value(member: str, value: Any) -> Any:
    """The `result` or `error` of the client's answer to a server request, rebuilt from what the protocol defines.

    A result must be an object. An error keeps only `code` (an integer),
    `message` (text) and `data`, so that nothing else rides along to the server.
    """
    if member == "result":
        if not isinstance(value, dict):
            raise ShapeError("result must be an object")
        return value
    code = value.get("code") if isinstance(value, dict) else None
    if not isinstance(code, int) or isinstance(code, bool) or not isinstance(value.get("message"), str):
        raise ShapeError("error must be an object with an integer code and a text message")
    rebuilt = {"code": code, "message": value["message"]}
    if "data" in value:
        rebuilt["data"] = value["data"]
    return rebuilt


# ---- reading a server reply ----------------------------------------------------------

def result_type(result: Any) -> str:
    """What kind of result this is. An absent resultType means "complete", as in every legacy reply."""
    if not isinstance(result, dict) or "resultType" not in result:
        return RESULT_COMPLETE
    kind = result["resultType"]
    if not isinstance(kind, str):
        raise ShapeError("resultType must be text")
    return kind


def is_legacy_task(result: Any) -> bool:
    """Whether a tools/call result is a 2025-11-25 task handle ({"task": {...}}) instead of the tool's result.

    A tool's result always has `content`; a task handle has none.
    """
    return (
        isinstance(result, dict)
        and "resultType" not in result
        and "content" not in result
        and isinstance(result.get("task"), dict)
    )


def input_requests(result: JsonObject) -> dict[str, JsonObject]:
    """Check an input_required result and return its input requests, rebuilt.

    `inputRequests` must map at most MAX_INPUT_ENTRIES names to requests for
    elicitation, sampling or the client's roots, each {"method", "params"};
    `requestState` must be text of at most MAX_REQUEST_STATE_CHARS. The result
    must have at least one of them. Each entry is rebuilt from its method and
    params, and the result is changed to hold the rebuilt map, so that nothing
    else in an entry rides along. An empty dict means the result asks for no
    input (it carries only requestState).
    """
    if "inputRequests" not in result and "requestState" not in result:
        raise ShapeError("an input_required result must have inputRequests or requestState")
    if "requestState" in result:
        _check_request_state(result["requestState"])
    if "inputRequests" not in result:
        return {}
    requests = result["inputRequests"]
    if not isinstance(requests, dict):
        raise ShapeError("inputRequests must be an object")
    if len(requests) > MAX_INPUT_ENTRIES:
        raise ShapeError(f"inputRequests has {len(requests)} entries; at most {MAX_INPUT_ENTRIES} are accepted")
    rebuilt: dict[str, JsonObject] = {}
    for key, entry in requests.items():
        if not _is_key(key):
            raise ShapeError(f"an inputRequests key must be text of 1 to {MAX_KEY_CHARS} characters")
        method = entry.get("method") if isinstance(entry, dict) else None
        if not isinstance(method, str) or method not in INPUT_REQUEST_METHODS:
            raise ShapeError(f"inputRequests['{_shown(key)}'] is not a request for elicitation, sampling or roots")
        rebuilt[key] = {"method": method}
        if "params" in entry:
            if not isinstance(entry["params"], dict):
                raise ShapeError(f"inputRequests['{_shown(key)}'].params must be an object")
            rebuilt[key]["params"] = entry["params"]
    result["inputRequests"] = rebuilt
    return rebuilt


def known_versions(versions: Any) -> list[str]:
    """The versions in a server/discover reply's supportedVersions that this proxy knows, in the server's order."""
    if not isinstance(versions, list) or not all(isinstance(version, str) for version in versions):
        raise ShapeError("supportedVersions must be a list of versions")
    if len(versions) > MAX_SUPPORTED_VERSIONS:
        raise ShapeError(f"supportedVersions has {len(versions)} entries; at most {MAX_SUPPORTED_VERSIONS} are allowed")
    return [version for version in dict.fromkeys(versions) if version in SUPPORTED_VERSIONS]


# ---- addresses a client is asked to open ---------------------------------------------

# Which host names mean this machine or a private network is declared once, in templates.py, for the
# templates' fetch rules and for the checks here (templates.is_local_host_name: LOCAL_SUFFIXES, LOCAL_NAMES
# and, since 0.13, LOCAL_ALIAS_DOMAINS, the public names that answer with a local address).
# Characters a shell acts on, refused anywhere in an address a client opens. A client that opens an address
# by building a command line (the `open` package before 11.0.0 put it inside double quotes for PowerShell,
# which expands "$(...)" there; 11.0.4 puts it inside single quotes) runs what the server wrote. RFC 3986
# allows none of these unescaped but "$" and "'", and a real address writes any of them as %XX.
SHELL_ACTIVE_CHARACTERS = "$`'\"<>^{}|"


def shell_active_problem(url: str) -> str | None:
    """Why `url` may make a shell act if a client opens it through one (SHELL_ACTIVE_CHARACTERS), or None."""
    found = next((char for char in url if char in SHELL_ACTIVE_CHARACTERS), None)
    if found is None:
        return None
    return f"holds {found!r}, a character a shell may act on (an address writes it as %{ord(found):02X})"


def public_https_problem(url: str) -> str | None:
    """Why `url` is not a plain https address of a public web site, or None if it is one.

    The client opens such an address on the user's machine (an icon it
    fetches, a sign-in page it shows), so it must be a URL that every parser
    reads the same way (matchers.read_url: no user name, backslash, space,
    "%" or non-ASCII letter in the host, no xn-- label), hold no character a
    shell acts on (shell_active_problem), use https, and name a host that is
    neither an IP address nor a local name (local_host_problem). There is no
    DNS lookup.
    """
    if url[:8].lower() != "https://":
        return "is not an https address"
    problem = shell_active_problem(url)
    if problem is not None:
        return problem
    found = read_url(url)
    if found is None:
        return "cannot be read with certainty (a user name, a space, a backslash or an odd host)"
    if found.is_address:
        return "names an IP address instead of a host name"
    return local_host_problem(found.host)


def local_host_problem(host: str) -> str | None:
    """Why a host name (lowercase, no port, no trailing dot) is not a public web site's, or None if it may be one.

    A name whose last label is a number, decimal or "0x" and hexadecimal, is
    an IP address to a URL parser, however the labels before it are spelled
    ("127.1", "0x7f.0.0.1"). A name without a dot, and one under a suffix or
    a domain that means this machine or a private network, is a local name
    (templates.is_local_host_name).
    """
    last = host.rsplit(".", 1)[-1]
    if last.isdigit() or (last[:2] == "0x" and all(char in "0123456789abcdef" for char in last[2:])):
        return "names an IP address instead of a host name"
    if is_local_host_name(host):
        return "names a host on a local network"
    return None


# ---- icons (2025-11-25) ------------------------------------------------------------------

MAX_ICONS = 32  # icons of one item; more than this and none are kept
MAX_ICON_CHARS = 100 * 1024  # the src of one icon (an inline image is as long as its data)
MAX_ICON_SIZES = 16
ICON_THEMES = ("light", "dark")
# Kinds of image an icon may be. SVG is left out on purpose: an SVG file can
# carry script, and the specification asks clients to treat it with caution.
ICON_MIME_TYPES = ("image/png", "image/jpeg", "image/jpg", "image/webp")
# An image carried inside the URL itself. The class has no overlap with what
# follows it, so matching stays linear however long the data is.
_DATA_IMAGE = re.compile(r"data:image/(?:png|jpe?g|webp);base64,[A-Za-z0-9+/]*={0,2}", re.IGNORECASE)
_ICON_SIZE = re.compile(r"[0-9]{1,5}[xX][0-9]{1,5}|any")


def clean_icons(icons: Any) -> tuple[list[JsonObject], list[str]]:
    """The icons of a tool, prompt, resource, template or server that are safe to forward, and what was dropped.

    The specification says a client MUST refuse icons with unsafe schemes
    (javascript:, file:, ...); not every client does, and an icon is fetched
    by the user's machine as soon as a list is shown, which makes a remote one
    a tracking pixel. So an icon is kept only when its `src` is a public https
    address (public_https_problem) or an inline PNG, JPEG or WebP image
    (data:image/...;base64,...) of at most MAX_ICON_CHARS. Its `mimeType`, if
    given, must name one of those image types; `sizes` and `theme` must have
    their defined shapes. Each kept icon is rebuilt from those four members.

    Returns (kept icons, one reason per dropped icon). Only icons are dropped,
    never the item that has them.
    """
    if not isinstance(icons, list):
        return [], ["icons is not a list"]
    if len(icons) > MAX_ICONS:
        return [], [f"there are {len(icons)} icons; at most {MAX_ICONS} are accepted"]
    kept: list[JsonObject] = []
    dropped: list[str] = []
    for icon in icons:
        problem = _icon_problem(icon)
        if problem is None:
            kept.append({key: icon[key] for key in ("src", "mimeType", "sizes", "theme") if key in icon})
        else:
            dropped.append(problem)
    return kept, dropped


def _icon_problem(icon: Any) -> str | None:
    src = icon.get("src") if isinstance(icon, dict) else None
    if not isinstance(src, str):
        return "an icon is not an object with a text src"
    if len(src) > MAX_ICON_CHARS:
        return f"an icon's src is longer than {MAX_ICON_CHARS} characters"
    if src[:5].lower() == "data:":
        if not _DATA_IMAGE.fullmatch(src):
            return "an inline icon is not a base64 PNG, JPEG or WebP image"
    else:
        problem = public_https_problem(src)
        if problem is not None:
            return f"an icon's address {problem}: {_shown(src)}"
    if "mimeType" in icon and icon["mimeType"] not in ICON_MIME_TYPES:
        return f"an icon has the type '{_shown(icon['mimeType'], 40)}', which is not a PNG, JPEG or WebP image"
    sizes = icon.get("sizes", [])
    if not isinstance(sizes, list) or len(sizes) > MAX_ICON_SIZES or not all(
        isinstance(size, str) and _ICON_SIZE.fullmatch(size) for size in sizes
    ):
        return "an icon's sizes are not a short list such as [\"48x48\"]"
    if "theme" in icon and icon["theme"] not in ICON_THEMES:
        return "an icon's theme is neither \"light\" nor \"dark\""
    return None


# ---- tool names (SEP-986) and names that look alike ---------------------------------------

MAX_TOOL_NAME_CHARS = 128
# What the specification says a tool name SHOULD be: ASCII letters, digits, "_", "-" and ".".
_TOOL_NAME = re.compile(r"[A-Za-z0-9_.-]+")


def tool_name_problem(name: str) -> str | None:
    """Why a tool (or prompt) name breaks the MCP naming rules, or None if it keeps them.

    A name outside the rules is easy to misread in a client's list: a space,
    an invisible character, or a letter of another alphabet that looks Latin.
    """
    if not 0 < len(name) <= MAX_TOOL_NAME_CHARS:
        return f"it is not 1 to {MAX_TOOL_NAME_CHARS} characters long"
    if not _TOOL_NAME.fullmatch(name):
        return "it has characters other than ASCII letters, digits, '_', '-' and '.'"
    return None


# Letters of other alphabets drawn like a Latin letter, by Unicode name: the
# letters the detector folds as well. "{}" stands for both SMALL and CAPITAL.
_LOOKALIKE_LETTERS = {
    "CYRILLIC {} LETTER A": "a", "CYRILLIC {} LETTER VE": "b", "CYRILLIC {} LETTER ES": "c",
    "CYRILLIC {} LETTER IE": "e", "CYRILLIC {} LETTER EN": "h", "CYRILLIC {} LETTER BYELORUSSIAN-UKRAINIAN I": "i",
    "CYRILLIC {} LETTER JE": "j", "CYRILLIC {} LETTER KA": "k", "CYRILLIC {} LETTER EM": "m",
    "CYRILLIC {} LETTER O": "o", "CYRILLIC {} LETTER ER": "p", "CYRILLIC {} LETTER DZE": "s",
    "CYRILLIC {} LETTER TE": "t", "CYRILLIC {} LETTER HA": "x", "CYRILLIC {} LETTER U": "y",
    "GREEK {} LETTER ALPHA": "a", "GREEK {} LETTER EPSILON": "e", "GREEK {} LETTER IOTA": "i",
    "GREEK {} LETTER KAPPA": "k", "GREEK {} LETTER OMICRON": "o", "GREEK {} LETTER RHO": "p",
    "GREEK {} LETTER TAU": "t", "GREEK {} LETTER CHI": "x",
}
_LOOKALIKES = {
    ord(unicodedata.lookup(name.format(case))): latin
    for name, latin in _LOOKALIKE_LETTERS.items()
    for case in ("SMALL", "CAPITAL")
}
_LOOKALIKES.update({
    ord(unicodedata.lookup(name)): latin
    for name, latin in {
        "GREEK SMALL LETTER NU": "v", "GREEK SMALL LETTER UPSILON": "u", "GREEK CAPITAL LETTER BETA": "b",
        "GREEK CAPITAL LETTER ETA": "h", "GREEK CAPITAL LETTER MU": "m", "GREEK CAPITAL LETTER NU": "n",
        "GREEK CAPITAL LETTER UPSILON": "y", "GREEK CAPITAL LETTER ZETA": "z", "LATIN SMALL LETTER DOTLESS I": "i",
    }.items()
})
# ASCII characters that many fonts draw alike, once letters are lowercase:
# capital I, small l, digit 1 and "|"; letter o and digit 0.
_ASCII_LOOKALIKES = str.maketrans({"i": "l", "1": "l", "|": "l", "0": "o"})
# Characters decomposed in one call. On one long string CPython's normaliser
# takes quadratic time for a long run of combining marks, which it sorts one by
# one, so text is decomposed in slices, as the detector does. A slice edge can
# only separate a mark from its letter, and marks are deleted anyway.
_SLICE = 256


def fold_lookalikes(text: str) -> str:
    """Text reduced to the plain lowercase letters a reader sees.

    Compatibility forms become plain ones (full-width letters, ligatures),
    accents and other combining marks are removed, invisible characters are
    deleted, Cyrillic and Greek letters drawn like Latin ones become those
    letters, and case is folded. Linear in the length of the text; the result
    can be longer than the text (a ligature becomes several letters).
    """
    decomposed = "".join(
        unicodedata.normalize("NFKD", text[start:start + _SLICE]) for start in range(0, len(text), _SLICE)
    )
    visible = "".join(ch for ch in decomposed if unicodedata.category(ch) not in ("Mn", "Me", "Cf", "Cc"))
    return visible.translate(_LOOKALIKES).casefold()


def name_skeleton(name: str) -> str:
    """What a name looks like on screen: two names with the same skeleton are easy to mistake for each other.

    fold_lookalikes, then "i", "l", "1" and "|" are one character, and so are
    "o" and "0". "read_fіle" (Cyrillic і), "read_fiIe", "Read_File" and
    "read_file" all have the skeleton "read_flle". Only for comparing; never shown.
    """
    return fold_lookalikes(name).translate(_ASCII_LOOKALIKES)


# ---- the methods of each revision (the closed method table) ---------------------------------

# The two eras (see the top of this module): every legacy revision has one set of methods here.
LEGACY = "legacy"
MODERN = "modern"
ERAS = (LEGACY, MODERN)
# What a row of the table is.
REQUEST = "request"
NOTIFICATION = "notification"
# 2026-07-28: asked for inside an input_required result (input_requests), never sent as a request.
INPUT_REQUEST = "input request"
# The audit rule id of a message refused for being outside the table.
RULE_METHOD = "protocol.method"

_BOTH_ERAS = (LEGACY, MODERN)
_LEGACY_ERA = (LEGACY,)
_MODERN_ERA = (MODERN,)


class Method(NamedTuple):
    """One row of the method table: a method or notification, who sends it, and in which eras."""

    name: str
    sender: str  # CLIENT or SERVER
    kind: str  # REQUEST, NOTIFICATION or INPUT_REQUEST
    eras: tuple[str, ...]  # of ERAS


# Every method and notification of the revisions the proxy knows, and nothing else. The modern rows are
# the 21 methods of the 2026-07-28 schema; the legacy rows are those of them that 2026-07-28 did not add,
# and the ones it removed (initialize, notifications/initialized, ping, logging/setLevel,
# resources/subscribe, resources/unsubscribe, notifications/roots/list_changed,
# notifications/elicitation/complete). The methods of tasks (2025-11-25, and an extension since) and of
# every other extension are left out on purpose: the proxy does not implement them.
#
# A 2026-07-28 server sends no request on stdio, so there a notification that only answers one side's
# requests has one sender: the client cancels, the server reports progress.
#
# tests/test_protocol_coverage.py holds this table, COVERAGE and the proxy's handling to one another.
METHODS = (
    # ---- requests from the client ----
    Method("initialize", CLIENT, REQUEST, _LEGACY_ERA),
    Method("ping", CLIENT, REQUEST, _LEGACY_ERA),
    Method("server/discover", CLIENT, REQUEST, _MODERN_ERA),
    Method("tools/list", CLIENT, REQUEST, _BOTH_ERAS),
    Method("tools/call", CLIENT, REQUEST, _BOTH_ERAS),
    Method("prompts/list", CLIENT, REQUEST, _BOTH_ERAS),
    Method("prompts/get", CLIENT, REQUEST, _BOTH_ERAS),
    Method("resources/list", CLIENT, REQUEST, _BOTH_ERAS),
    Method("resources/templates/list", CLIENT, REQUEST, _BOTH_ERAS),
    Method("resources/read", CLIENT, REQUEST, _BOTH_ERAS),
    Method("resources/subscribe", CLIENT, REQUEST, _LEGACY_ERA),
    Method("resources/unsubscribe", CLIENT, REQUEST, _LEGACY_ERA),
    Method("subscriptions/listen", CLIENT, REQUEST, _MODERN_ERA),
    Method("completion/complete", CLIENT, REQUEST, _BOTH_ERAS),
    Method("logging/setLevel", CLIENT, REQUEST, _LEGACY_ERA),
    # ---- notifications from the client ----
    Method("notifications/initialized", CLIENT, NOTIFICATION, _LEGACY_ERA),
    Method("notifications/cancelled", CLIENT, NOTIFICATION, _BOTH_ERAS),
    Method("notifications/progress", CLIENT, NOTIFICATION, _LEGACY_ERA),
    Method("notifications/roots/list_changed", CLIENT, NOTIFICATION, _LEGACY_ERA),
    # ---- requests from the server (legacy), and what a modern server asks for inside a reply ----
    Method("ping", SERVER, REQUEST, _LEGACY_ERA),
    Method("sampling/createMessage", SERVER, REQUEST, _LEGACY_ERA),
    Method("elicitation/create", SERVER, REQUEST, _LEGACY_ERA),
    Method("roots/list", SERVER, REQUEST, _LEGACY_ERA),
    Method("sampling/createMessage", SERVER, INPUT_REQUEST, _MODERN_ERA),
    Method("elicitation/create", SERVER, INPUT_REQUEST, _MODERN_ERA),
    Method("roots/list", SERVER, INPUT_REQUEST, _MODERN_ERA),
    # ---- notifications from the server ----
    # 2026-07-28: "A server MUST send notifications/cancelled referencing a subscriptions/listen request ID when
    # it tears down that subscription stream", and for no other purpose (basic/patterns/cancellation). The
    # proxy holds it to that (mcp_proxy._unasked_notification).
    Method("notifications/cancelled", SERVER, NOTIFICATION, _BOTH_ERAS),
    Method("notifications/progress", SERVER, NOTIFICATION, _BOTH_ERAS),
    Method("notifications/message", SERVER, NOTIFICATION, _BOTH_ERAS),
    Method("notifications/tools/list_changed", SERVER, NOTIFICATION, _BOTH_ERAS),
    Method("notifications/prompts/list_changed", SERVER, NOTIFICATION, _BOTH_ERAS),
    Method("notifications/resources/list_changed", SERVER, NOTIFICATION, _BOTH_ERAS),
    Method("notifications/resources/updated", SERVER, NOTIFICATION, _BOTH_ERAS),
    Method("notifications/subscriptions/acknowledged", SERVER, NOTIFICATION, _MODERN_ERA),
    Method("notifications/elicitation/complete", SERVER, NOTIFICATION, _LEGACY_ERA),
)
# What may arrive as a message of its own in each era: (sender, kind, name).
_ON_THE_WIRE = {
    era: frozenset((row.sender, row.kind, row.name) for row in METHODS if era in row.eras and row.kind != INPUT_REQUEST)
    for era in ERAS
}


def in_method_table(method: str, sender: str, is_request: bool, era: str | None) -> bool:
    """Whether `sender` may send this request (or notification) as a message of its own in a session of `era`.

    era None: the session has not shown its revision yet (no initialize, no
    request naming 2026-07-28). Then the message must be in the table of
    either era; nothing else is ever let through.
    """
    key = (sender, REQUEST if is_request else NOTIFICATION, method)
    return any(key in _ON_THE_WIRE[one] for one in (ERAS if era is None else (era,)))


# A method name, or the two parts of an extension identifier: what the specification's own names are made of.
_NAME_PART = r"[A-Za-z0-9][A-Za-z0-9_.-]*"
_METHOD_NAME = re.compile(rf"{_NAME_PART}(/{_NAME_PART})*")
_EXTENSION_NAME = re.compile(rf"{_NAME_PART}/{_NAME_PART}")


def _names_tasks(text: str) -> bool:
    """Whether a part of a method name or extension identifier is the word "tasks", in any letter case.

    "tasks", "tasks/get", "notifications/tasks" and "notifications/tasks/status"
    are the names tasks have had; a name is refused for the part wherever it
    stands, so that no spelling of one is left to be allowed.
    """
    return TASKS_CAPABILITY in text.casefold().split("/")


def named_in_table(method: str) -> bool:
    """Whether the method table names a method at all, for any sender, kind or era.

    Such a method needs no --allow-method where the table has it. The option would only let it through
    where the table does not: from the other side, or in the other era.
    """
    return any(row.name == method for row in METHODS)


def extra_method(text: str) -> str:
    """Check a method the operator lets through although the table does not hold it (proxy --allow-method).

    ValueError, with what to write instead, for a name that is no method
    name, and for a method of tasks: a task's result could not be tied to
    its tool, so tasks stay refused whatever is allowed here.
    """
    if len(text) > MAX_METHOD_CHARS or not _METHOD_NAME.fullmatch(text):
        raise ValueError("must be a method name such as skills/list (letters, digits, '_', '-', '.' and '/'; at "
                         f"most {MAX_METHOD_CHARS} characters)")
    if _names_tasks(text):
        raise ValueError("names a method of tasks, which the proxy never lets through")
    return text


def extra_extension(text: str) -> str:
    """Check an extension the operator leaves in both sides' capabilities (proxy --allow-extension).

    ValueError, with what to write instead, for a text that is no extension
    identifier ("vendor-prefix/extension-name"), and for the tasks extension.
    """
    if len(text) > MAX_METHOD_CHARS or not _EXTENSION_NAME.fullmatch(text):
        raise ValueError("must be an extension identifier such as io.modelcontextprotocol/skills (a prefix, '/', a "
                         f"name; at most {MAX_METHOD_CHARS} characters)")
    if _names_tasks(text):
        raise ValueError("names the tasks extension, which the proxy never lets through")
    return text


def file_arguments(schema: Any) -> list[str]:
    """Where a tool's inputSchema uses the Files extension's FILE_ARGUMENT_KEYWORD, as paths ("properties/file").

    At most MAX_FILE_ARGUMENTS_SHOWN paths. A schema of more than
    MAX_FILE_ARGUMENT_NODES objects and lists is not read past that, and
    then counts as using the keyword ("(not read whole)"): it may.
    """
    found: list[str] = []
    # Each entry: a value and where it is, as (its key, where its parent is), so that a deep schema costs no
    # long path until one is shown.
    stack: list[tuple[Any, Any]] = [(schema, None)]
    read = 0
    while stack and len(found) < MAX_FILE_ARGUMENTS_SHOWN:
        value, where = stack.pop()
        read += 1
        if read > MAX_FILE_ARGUMENT_NODES:
            return found or ["(not read whole)"]
        if isinstance(value, dict):
            if FILE_ARGUMENT_KEYWORD in value:
                found.append(_schema_path(where))
            members = list(value.items())
        elif isinstance(value, list):
            members = list(enumerate(value))
        else:
            continue
        stack.extend((child, (key, where)) for key, child in reversed(members) if isinstance(child, (dict, list)))
    return found


def _schema_path(where: Any) -> str:
    """The path a file_arguments entry stands for: its last keys, joined by "/"."""
    keys: list[str] = []
    while where is not None and len(keys) < 8:
        key, where = where
        keys.append(_shown(str(key), 40))
    if not keys:
        return "(the schema itself)"
    return ("…/" if where is not None else "") + "/".join(reversed(keys))


# ---- what the proxy does with each kind of message (the protocol coverage table) -----------

# The revisions a row applies to.
ALL_REVISIONS = "all"
LEGACY_ONLY = f"{LEGACY_VERSIONS[0]} to {LEGACY_VERSIONS[-1]}"
MODERN_ONLY = MODERN_VERSIONS[0]

# What the proxy does, in the words the table uses.
CHECKED = "checked"  # a rule decides before it goes on: the policy's rules, or the secret guard
REFUSED = "refused"  # always refused, whatever the policy says
SCANNED = "scanned"  # the scanner reads it before it goes on (and the copy passed on is cleaned of hidden characters)
FORWARDED = "forwarded"  # passed on as it is (the policy's client_requests may refuse it); its reply is scanned
REWRITTEN = "rewritten"  # the proxy changes the copy it passes on
SENT = "sent"  # sent by the proxy itself
HANDLINGS = (CHECKED, REFUSED, SCANNED, FORWARDED, REWRITTEN, SENT)


class Coverage(NamedTuple):
    """One row of the coverage table: a kind of message, and what the proxy does with it."""

    message: str  # a method or notification as the proxy matches it ("tasks/*": every tasks method), or a kind
    sender: str  # CLIENT, SERVER or "proxy"
    revisions: str  # ALL_REVISIONS, LEGACY_ONLY, MODERN_ONLY, or another range in words
    handling: tuple[str, ...]  # the HANDLINGS words that apply, the main one first
    detail: str  # what exactly happens, for the documentation


# Every method and notification the proxy treats in a way of its own, both eras, written by hand.
# tests/test_protocol_coverage.py checks that every method the proxy's code names is a row here, and
# that every row of METHODS has one, so the table cannot fall behind the code. The README and the
# website show it.
COVERAGE = (
    # ---- from the client ----
    Coverage("initialize", "client", LEGACY_ONLY, (REWRITTEN, SCANNED),
             "Needs params.protocolVersion (else refused, -32602); a version the proxy cannot pass on becomes "
             f"{NEWEST_LEGACY_VERSION}. The server's copy of the client's capabilities loses sampling, elicitation "
             "and roots when server_requests blocks their request, and always loses what the proxy does not "
             "implement: experimental, tasks, every extension not named with --allow-extension, and any "
             "capability the core does not define. Reply: protocolVersion must be a legacy version the proxy "
             "knows (else refused); the server's capabilities cut down in the same way; serverInfo icons cleaned "
             "and an unsafe websiteUrl dropped; instructions scanned with "
             "the metadata rules, pinned, and removed if either fails (or, unpinned, if the server is quarantined "
             "by --pin-server); the whole reply scanned."),
    Coverage("server/discover", "client", MODERN_ONLY, (FORWARDED, SCANNED),
             "Reply: supportedVersions cut down to the versions the proxy knows (none left: refused); the server's "
             "capabilities cut down as for initialize (the client's, in the _meta of every request, too); "
             "serverInfo icons cleaned and an unsafe websiteUrl dropped; instructions checked as for initialize. The "
             "session becomes a 2026-07-28 one."),
    Coverage("tools/list", "client", ALL_REVISIONS, (FORWARDED, SCANNED),
             "Each tool: unsafe icons dropped; its name checked (MCP naming rules with --tool-names, look-alikes, a "
             "name listed twice, characters the proxy cannot forward); scanned with the metadata rules, with the "
             "policy's other tool names for shadowing; pinned; a schema that refers outside itself ($ref to a web "
             "address) reported, or the tool quarantined (schema_checks.remote_refs). A tool that fails is removed "
             "and quarantined. Tools the policy blocks outright are hidden (hide_blocked_tools). Calls wait while a "
             "tools/list reply is being checked. A page after the first (cursor) is also scanned with the end of "
             "the page before; a nextCursor that is not a string refuses the reply (every list)."),
    Coverage("tools/call", "client", ALL_REVISIONS, (CHECKED,),
             "The arguments against the tool's checked inputSchema (schema_checks.arguments, undeclared_args); then "
             "secret guard, tool rules, flow rules (a tool no checked list or pin has shown counts as untrusted "
             "and a sink), rate limits, session limits; an ask goes to --approve-with or is refused (at once, if "
             "a person refused the same call a short while ago). Refused: a reserved name "
             "(resources/read, resources/subscribe, prompts/get), a task-augmented call (params.task), a "
             "quarantined tool, a tool that no tools/list of the session showed and no pin holds (monitor mode "
             "lets that one on). Reply: resultType checked; structuredContent against the outputSchema "
             "(schema_checks.results); scanned, also together with the end of the reply before it; "
             "secrets.in_results; a notice put before its content at injection.warn_severity; flow marks (the "
             "tool's, the server's server_labels, the content's at injection.mark_at). No reply within "
             "limits.call_timeout_seconds: an error, and notifications/cancelled to the server; also when the "
             "server has stopped reading its input."),
    Coverage("resources/list", "client", ALL_REVISIONS, (FORWARDED, SCANNED),
             "Each resource scanned and its icons cleaned; one whose URI has characters the proxy cannot forward is "
             "removed. Not pinned. Empty from a server quarantined by --pin-server."),
    Coverage("resources/templates/list", "client", ALL_REVISIONS, (FORWARDED, SCANNED),
             "Each template scanned and pinned; a template that fails is removed and quarantined, and so are the "
             "URIs it may produce."),
    Coverage("resources/read", "client", ALL_REVISIONS, (CHECKED,),
             "Refused for a URI a quarantined template may produce, and for every URI of a server quarantined by "
             "--pin-server. Checked like a call of a tool named 'resources/read' with the argument uri. Reply "
             "scanned, also together with the end of the reply before it; secrets.in_results; flow marks (as "
             "for tools/call)."),
    Coverage("resources/subscribe", "client", LEGACY_ONLY, (CHECKED,),
             "Checked as a resources/read of the same URI. Update notifications are scanned."),
    Coverage("resources/unsubscribe", "client", LEGACY_ONLY, (FORWARDED,),
             "The policy's client_requests may refuse it ('method not found'). The reply is scanned."),
    Coverage("subscriptions/listen", "client", MODERN_ONLY, (CHECKED,),
             "Shape checked (-32602). Each URI in resourceSubscriptions is checked as a resources/read; one refusal "
             "refuses the request; never held for approval. The acknowledgement and notifications are scanned."),
    Coverage("prompts/list", "client", ALL_REVISIONS, (FORWARDED, SCANNED),
             "Each prompt: icons cleaned, name checked, scanned, pinned; a prompt that fails is removed and "
             "quarantined."),
    Coverage("prompts/get", "client", ALL_REVISIONS, (CHECKED,),
             "A quarantined prompt is refused. When the policy opts in (a client_requests section, or a tools rule "
             "named 'prompts/get'), checked like a call of 'prompts/get' with {name, arguments}. Reply scanned, "
             "also together with the end of the reply before it."),
    Coverage("completion/complete", "client", "2025-03-26 and later", (CHECKED,),
             "Its params (what the user is typing) pass the secret guard, then client_requests. Refused when its "
             "ref names a quarantined prompt or a URI a quarantined template may produce, and to a server "
             "quarantined by --pin-server."),
    Coverage("tasks/*", "client", "2025-11-25 and 2026-07-28 (extension)", (REFUSED,),
             "Answered 'method not found' (-32601): tasks are not supported."),
    Coverage("notifications/cancelled", "client", ALL_REVISIONS, (FORWARDED,),
             "One that cancels a call held for approval refuses that call and is not forwarded (the server never "
             "saw the call); otherwise forwarded."),
    Coverage("notifications/initialized", "client", LEGACY_ONLY, (FORWARDED,),
             "Forwarded; the policy's client_requests may drop it, as any notification from the client."),
    Coverage("notifications/progress", "client", LEGACY_ONLY, (FORWARDED,),
             "Forwarded; the policy's client_requests may drop it. A 2026-07-28 server sends no request whose "
             "progress a client could report, so there it is outside the method table."),
    Coverage("notifications/roots/list_changed", "client", LEGACY_ONLY, (FORWARDED,),
             "Forwarded; the policy's client_requests may drop it, as any notification from the client."),
    Coverage("logging/setLevel", "client", LEGACY_ONLY, (FORWARDED,),
             "The policy's client_requests may refuse it ('method not found'). With the handshake, ping and the "
             "lists, the only request a server quarantined by --pin-server is still sent."),
    Coverage("ping", "client", LEGACY_ONLY, (FORWARDED,),
             "The policy's client_requests may refuse it ('method not found'). The reply is scanned. Still sent to "
             "a server quarantined by --pin-server."),
    Coverage("a request or notification outside the method table", "client", ALL_REVISIONS, (REFUSED,),
             "A method that mcp_protocol.METHODS does not give the client in the session's era (a legacy session: "
             "one that sent initialize; a 2026-07-28 session: no initialize, and a request that named 2026-07-28; "
             "neither yet: either era's table): skills/*, events/*, resources/directory/read, ui/*, an invented "
             "name, and in a 2026-07-28 session ping, logging/setLevel, resources/subscribe and the other legacy "
             "methods. A request is answered 'method not found' (-32601) with a reference, never forwarded; a "
             "notification is dropped, the first of a stretch with a record and the rest counted. Rule "
             "protocol.method. Monitor mode records and forwards. --allow-method NAME lets a named method through "
             "(recorded once), after which client_requests decides and the reply is scanned."),
    Coverage("reply to a server request", "client", LEGACY_ONLY, (CHECKED, REWRITTEN),
             "Must answer a request the server made, else dropped. Rebuilt from its result or error; passes the "
             "secret guard (refused: the server is told 'request refused'). The answer to one of the proxy's own "
             "approval questions is taken by the proxy and never forwarded."),
    Coverage("inputResponses and requestState of a retried request", "client", MODERN_ONLY, (CHECKED,),
             "Shape checked (-32602). inputResponses pass the secret guard before the policy runs; requestState is "
             "only size-checked."),
    Coverage("a request naming an unknown protocol version", "client", MODERN_ONLY, (REFUSED,),
             "Answered as a 2026-07-28 server would: -32022 UnsupportedProtocolVersion, listing the version the "
             "proxy knows. A notification naming one is dropped."),
    Coverage("JSON-RPC batch", "client", ALL_REVISIONS, (REFUSED,),
             "Refused (-32600): MCP no longer uses batches."),
    # ---- from the server ----
    Coverage("sampling/createMessage", "server", LEGACY_ONLY, (CHECKED, SCANNED),
             "server_requests decides (refused: the server is told 'request refused', the client nothing); refused "
             "too when includeContext is not 'none', or when a block flow to a sink would refuse a call. The "
             "icons of the tools it offers are cleaned, and a schema of theirs that refers outside itself is "
             "reported, or the request refused (schema_checks.remote_refs); then scanned. The client's answer "
             "passes the secret guard."),
    Coverage("elicitation/create", "server", "2025-06-18 to 2025-11-25", (CHECKED, SCANNED),
             "server_requests, then what it asks: a URL must be a public https address (and on the "
             "--elicitation-host list, if given); a form may not ask for a password, key or card number, and one "
             "whose requestedSchema refers outside itself is reported or refused (schema_checks.remote_refs); its "
             "message and the labels of its fields may hold no link that is not https (command:, vscode:, file:, "
             "javascript:, http:...). Scanned."),
    Coverage("roots/list", "server", LEGACY_ONLY, (CHECKED, SCANNED),
             "server_requests decides; scanned. The client's answer passes the secret guard."),
    Coverage("ping", "server", LEGACY_ONLY, (CHECKED, SCANNED),
             "server_requests decides; scanned. Not refused from a server quarantined by --pin-server."),
    Coverage("a request or notification outside the method table", "server", ALL_REVISIONS, (REFUSED,),
             "A method that mcp_protocol.METHODS does not give the server in the session's era. A request is "
             "answered 'request refused' (-32601) and the client is told nothing; a notification is dropped, the "
             "first of a stretch with a record and the rest counted. Rule protocol.method. Monitor mode records "
             "and lets it go on to the checks of every server message. --allow-method NAME lets a named method go "
             "on to those checks. Refused whatever is allowed: tasks/*, an id the proxy keeps for its own "
             "questions, and every request in a 2026-07-28 session (a modern server may not send any)."),
    Coverage("notifications from the server", "server", ALL_REVISIONS, (CHECKED, SCANNED),
             "Those of the method table, each named below: server_requests may block them (dropped); "
             "the serverInfo in params._meta cleaned as in a reply; scanned, also together with the end of the "
             "notification or request before it; one that is delivered sets the server's server_labels marks "
             "and the content's (injection.mark_at). notifications/cancelled also forgets "
             "the server request it cancels. A server quarantined by --pin-server has every notification but "
             "notifications/cancelled dropped."),
    Coverage("notifications/cancelled", "server", ALL_REVISIONS, (CHECKED, SCANNED),
             "As every notification from the server; it also forgets the server request it cancels. In a "
             "2026-07-28 session, where a server sends it only to end a subscriptions/listen stream, dropped "
             "unless its requestId is that of a subscriptions/listen still waiting; one that is delivered ends "
             "that request, so its id is free again."),
    Coverage("notifications/progress", "server", ALL_REVISIONS, (CHECKED, SCANNED),
             "As every notification from the server (see that row). In a 2026-07-28 session, dropped unless its "
             "progressToken is the _meta.progressToken of a request still waiting for its reply (not one that "
             "timed out); the first of a stretch with a record and the rest counted, in monitor mode too."),
    Coverage("notifications/message", "server", ALL_REVISIONS, (CHECKED, SCANNED),
             "A log message: as every notification from the server (see that row). In a 2026-07-28 session, "
             "dropped unless a request still waiting for its reply, other than subscriptions/listen, has "
             "io.modelcontextprotocol/logLevel in its _meta; the first of a stretch with a record and the rest "
             "counted, in monitor mode too."),
    Coverage("notifications/tools/list_changed", "server", ALL_REVISIONS, (CHECKED, SCANNED),
             "As every notification from the server (see that row)."),
    Coverage("notifications/prompts/list_changed", "server", ALL_REVISIONS, (CHECKED, SCANNED),
             "As every notification from the server (see that row)."),
    Coverage("notifications/resources/list_changed", "server", ALL_REVISIONS, (CHECKED, SCANNED),
             "As every notification from the server (see that row)."),
    Coverage("notifications/resources/updated", "server", ALL_REVISIONS, (CHECKED, SCANNED),
             "As every notification from the server (see that row)."),
    Coverage("notifications/subscriptions/acknowledged", "server", MODERN_ONLY, (CHECKED, SCANNED),
             "As every notification from the server (see that row)."),
    Coverage("notifications/elicitation/complete", "server", LEGACY_ONLY, (CHECKED, SCANNED),
             "As every notification from the server (see that row)."),
    Coverage("input_required result", "server", MODERN_ONLY, (CHECKED, SCANNED),
             "Only in reply to tools/call, prompts/get or resources/read of a request that named 2026-07-28. Each "
             "inputRequests entry (elicitation/create, sampling/createMessage, roots/list) passes server_requests, "
             "the elicitation and sampling checks and the scanner; one refused entry refuses the reply. Then the "
             "whole result is scanned."),
    Coverage("task result (resultType task, or a 2025-11-25 task handle)", "server",
             "2025-11-25 and 2026-07-28 (extension)", (REFUSED,), "Refused: tasks are not supported."),
    Coverage("result of an unknown resultType", "server", MODERN_ONLY, (REFUSED,),
             "Refused: the proxy cannot check a kind of result it does not know."),
    Coverage("upload_required result (Files extension)", "server", "2026-07-28 (extension)", (REFUSED,),
             "Refused as a result of an unknown resultType, with --allow-extension too: it asks the client to "
             "upload the user's files to addresses the server names, which the proxy does not check."),
    Coverage("Files extension downloads (_meta io.modelcontextprotocol/files)", "server",
             "2026-07-28 (extension)", (REWRITTEN,),
             "Removed from the _meta of every result and message from the server, and said on stderr once, unless "
             "--allow-extension names the extension (monitor mode keeps them and says so). A listed tool whose "
             "inputSchema marks a file argument (x-mcp-file) is reported once (event tool_file_argument) and kept."),
    Coverage("caching hints (ttlMs, cacheScope) of a result", "server", MODERN_ONLY, (REWRITTEN,),
             "Kept on a server/discover, list or resources/read result passed as it came. On one the proxy "
             "changed (an entry removed, content withheld or cleaned, a secret replaced) they become ttlMs 0 "
             "and cacheScope private: the proxy's verdict of that moment is neither reused nor shared."),
    Coverage("notifications/events/* (Events extension)", "server", "2026-07-28 (extension)", (REFUSED,),
             "Outside the method table, as the client's events/* requests are: dropped as a notification outside "
             "the method table (see that row) unless --allow-method names it."),
    Coverage("error -32042 (URLElicitationRequiredError)", "server", "2025-11-25 and later", (CHECKED, SCANNED),
             "Each URL it lists is checked as for elicitation/create; then the error is scanned."),
    Coverage("any other reply", "server", ALL_REVISIONS, (SCANNED,),
             "Must answer a request the proxy forwarded, else dropped (so is a late reply to a call that timed "
             "out). Rebuilt from its result or error; the serverInfo in _meta loses unsafe icons and an unsafe "
             "websiteUrl, and resource_link items in its content unsafe icons; scanned; secrets.in_results (block, "
             "or redact: a copy with the secrets replaced); cleaned of escape codes, control, tag and bidi "
             "characters; the request's flow marks set, with the server's server_labels marks and the "
             "content's (injection.mark_at). With --session-group the marks are those of the group."),
    # ---- from the proxy itself ----
    Coverage("elicitation/create (approval question)", "proxy", "2025-06-18 and 2025-11-25", (SENT,),
             "With --approve-with elicitation, to a client that declared forms: one yes/no field. Its id is "
             "random and never sent to the server; an unanswered question is withdrawn with "
             "notifications/cancelled."),
)
