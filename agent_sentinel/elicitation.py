"""Checks on what a server asks the user for through elicitation.

An elicitation (elicitation/create, or an entry of an input_required result
in MCP 2026-07-28) is shown to the person at the client, not to the model.
The injection scanner still reads it, but what makes an elicitation hostile is
what it asks the person to do, so two things are checked here:

* URL mode (2025-11-25 and later): the client shows the user an address to
  open, for a sign-in or a payment. It must be a plain https address of a
  public web site (mcp_protocol.public_https_problem), at most MAX_URL_CHARS
  long, and, when the operator listed hosts (proxy --elicitation-host), on one
  of them; with or without a list, it may hold no character a shell acts on
  (mcp_protocol.SHELL_ACTIVE_CHARACTERS). The same goes for the addresses in a URLElicitationRequiredError
  (-32042), which a server sends as the error reply to a request.
* Form mode: the specification says a server MUST NOT ask for passwords or
  other secrets in a form. A field whose name, title or description holds one
  of a few phrases that always mean a secret (SECRET_PHRASES) is refused.
  Words that only sometimes mean one (UNCLEAR_WORDS: "pin", "token", "key",
  ...) are reported to the operator, not refused: pin_message and token_count
  are ordinary fields.
  The form itself must have the flat shape the specification defines.
* Links in what is shown (0.12): a client that renders an elicitation's
  text as Markdown turns a link in it into something the user can click,
  and some links do more than open a web page (VS Code before 1.145.3 ran
  a "command:" link in an elicitation's message, CVE-2026-120779). The
  message of any mode, of the elicitations in a URLElicitationRequiredError,
  and a form field's title and description may hold no link that is not
  https (link_refusal). Since 0.13 an https link may not lead to this
  machine or a local network either, as a URL-mode address may not, and a
  link to another machine may not be written with backslashes, as a Windows
  share is, any more than with "//". Since 0.14 the HTML attributes srcset,
  poster, ping, data, background and cite are read as href and src are.

The functions are pure: they return a Review, or raise ShapeError for a
request whose shape cannot be checked, and the proxy acts on it.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Sequence

from .matchers import Matcher, build
from .mcp_protocol import (
    ShapeError,
    fold_lookalikes,
    local_host_problem,
    public_https_problem,
    shell_active_problem,
)
from .textutil import printable

ELICITATION_CREATE = "elicitation/create"
URL_ELICITATION_REQUIRED = -32042  # the error code of a URLElicitationRequiredError

MAX_URL_CHARS = 2048
MAX_FORM_FIELDS = 64
# A form field's name, title and description are short labels. Longer ones are
# refused rather than read in part, so a phrase cannot hide past what is read.
MAX_FIELD_NAME_CHARS = 256
MAX_FIELD_TEXT_CHARS = 4096
# The choices of one field (enum, enumNames, oneOf, items.enum, items.anyOf) that are read; more are refused.
MAX_FIELD_CHOICES = 512
# The message shown above a form. It is read whole for the phrases below, so a longer one is refused.
MAX_MESSAGE_CHARS = 65_536
# How much longer a label may become once normalised (NFKC). Ordinary text barely
# grows; one character such as U+FDFA becomes 18, which would let a form of short
# labels cost seconds to read. A label that grows more is refused as malformed.
MAX_NORMALISED_GROWTH = 2
MAX_URL_ELICITATIONS = 32  # addresses in one URLElicitationRequiredError
FORM_MODES = ("form", "url")
# What a form field may be (2025-11-25): text, a number, a yes/no, or a choice of several texts.
FIELD_TYPES = ("string", "number", "integer", "boolean", "array")
STRING_FORMATS = ("email", "uri", "date", "date-time")

# The audit log's rule ids for these checks (they are not rules written in the policy).
RULE_URL = "elicitation.url"
RULE_FORM = "elicitation.form"

# Phrases that always mean a secret, matched as whole words once a field's
# text is reduced to lowercase words ("apiKey" and "API_KEY" read "api key").
# A phrase of two words also matches written as one ("apikey", "passphrase"), so "pass word" covers
# "password", "passWord" and "pass_word".
SECRET_PHRASES = (
    "pass word", "pass phrase", "api key", "secret key", "private key", "card number", "credit card", "cvv", "cvc",
    "ssn", "social security", "seed phrase", "recovery phrase", "one time code",
)
# Words that mean a secret only sometimes. Reported, never refused.
UNCLEAR_WORDS = ("pin", "token", "secret", "otp", "2fa", "passcode", "credential", "credentials", "iban", "key")

# Each phrase also matches in the plural.
_SECRET_PHRASE = re.compile(
    r"\b(?:" + "|".join(phrase.replace(" ", " ?") for phrase in SECRET_PHRASES) + r")s?\b"
)
_UNCLEAR_WORD = re.compile(r"\b(?:" + "|".join(UNCLEAR_WORDS) + r")\b")
# A lowercase letter or digit followed by a capital starts a new word: "apiKey" is "api Key".
_CAMEL_CASE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_NOT_A_WORD = re.compile(r"[^a-z0-9]+")

# Links in an elicitation's text (link_refusal). The only scheme a link may have is https. In these
# places any other scheme is refused: a Markdown link's destination "[text](scheme:...)" (and one with no
# scheme that starts "//", which takes the scheme of the page it is shown in), a reference "[text]: scheme:x",
# an autolink "<scheme:x>", an HTML attribute href, src, action or formaction, and a bare "scheme://...".
# A "\" at the start of a target counts as the "/" a URL parser reads it as: "\\host\share\x.lnk", "/\host/x"
# and "\/host/x" lead to another machine as "//host/x" does, and Windows opens the first as a share.
LINK_SCHEME = "https"
# Schemes refused also written bare, as "scheme:x" in running text: a client that finds links in plain
# text may make one of them, and each opens an editor command, a local file or a script, not a web page.
BARE_LINK_SCHEMES = (
    "command", "vscode", "vscode-insiders", "vscodium", "cursor", "windsurf", "file", "javascript", "vbscript", "data",
)
# What a link target holds before its first ":" (no "/", "?" or "#" before it): a scheme, or text that a reader
# may decode to one ("%63ommand"), which is refused as well when it is not "https" itself. Read as one run
# (the lookahead and the reference to it do not give characters back), and no run reaches past the start of
# another target ("]", "="), so that each character is read once.
_TARGET_SCHEME = r"(?=([^\s:/?#\"'<>()\[\]=]+))\%d:"  # given the number of its group
_AUTOLINK_SCHEME = r"([a-z][a-z0-9+.-]+):"  # a scheme of two characters or more; one letter is a drive ("c:")
# Where a link's target begins, then its scheme (or two separators). Each optional space is followed by a
# character that no space is, so that a long run of spaces is read once.
_MARKDOWN_TARGET = r"\]\(\s*(?:<\s*)?"
# The attributes whose value is one address that a client rendering the HTML opens (href, action, formaction,
# cite) or loads (src, poster, data, background); since 0.14 the last four as well, whose "//host" passed.
_ATTRIBUTE_TARGET = r"\b(?:href|src|action|formaction|poster|data|background|cite)\s*=\s*(?:[\"']\s*)?"
_NO_SCHEME = r"([/\\]{2})"
_LINK_TARGET = re.compile(
    _MARKDOWN_TARGET + r"(?:" + _TARGET_SCHEME % 1 + r"|" + _NO_SCHEME + r")"
    r"|" + _ATTRIBUTE_TARGET + r"(?:" + _TARGET_SCHEME % 3 + r"|" + _NO_SCHEME + r")"
)
# The same two places with no scheme, for the text as it stands before Markdown's escapes are dropped: a
# renderer makes "\\host\share" of "\\\\host\\share" and "/host" of "\/host", and a client that shows the text
# without rendering it has the two separators as they were written.
_TARGET_WITHOUT_A_SCHEME = re.compile(_MARKDOWN_TARGET + _NO_SCHEME + r"|" + _ATTRIBUTE_TARGET + _NO_SCHEME)
# The attributes whose value is a LIST of addresses (0.14): srcset, candidates separated by commas, each an
# address and its size ("a.png 1x, //host/b.png 2x"), which a client loads; and ping, addresses separated by
# spaces, which a browser sends a request to when the link is followed. Each word of the value is read as the
# start of a target (_WORD_TARGET); a size ("2x", "100w") has neither a scheme nor two separators. The value
# runs to its closing quote, or, unquoted, to a space or ">".
_LIST_ATTRIBUTE = re.compile(r"\b(?:srcset|ping)\s*=\s*(?:\"([^\"]*)|'([^']*)|([^\s\"'>]*))")
_LIST_WORD = re.compile(r"[^\s,]+")
_WORD_TARGET = re.compile(_TARGET_SCHEME % 1 + r"|" + _NO_SCHEME)
# A target that needs a character after its colon, as an autolink and a reference do: "<note: this>" and
# "[1]: see below" are prose.
_LINK_TARGET_WITHOUT_SPACE = re.compile(r"(?:<|\]:\s*(?:<\s*)?)" + _AUTOLINK_SCHEME + r"(?=\S)")
_BARE_LINK = re.compile(
    r"(?<![a-z0-9+.-])(" + "|".join(re.escape(scheme) for scheme in BARE_LINK_SCHEMES) + r"):(?=\S)"
)
# A bare address "scheme://": the scheme is the run of scheme characters before "://", read back from it for at
# most MAX_SCHEME_CHARS (a longer one is not https either).
_ADDRESS_START = re.compile("://")
_SCHEME_BEFORE = re.compile(r"[a-z0-9+.-]+\Z")
MAX_SCHEME_CHARS = 64
# A backslash before ASCII punctuation, which CommonMark drops: "command\:x" is "command:x" in a link.
_MARKDOWN_ESCAPE = re.compile(r"\\(?=[!-/:-@\[-`{-~])")
# An https address anywhere in the text, with what stands where its host does: up to the first character that
# ends an address in running text or in a link, and no more than MAX_LINK_HOST_CHARS of it. "https:x" and
# "https:/x" are read like "https://x", as a URL parser reads them, and a "\" like a "/".
MAX_LINK_HOST_CHARS = 255
_HTTPS_LINK = re.compile(r"https:[/\\]{0,8}([^/?#\s\"'<>()]{0,%d})" % MAX_LINK_HOST_CHARS)
_HOST_NAME = re.compile(r"[a-z0-9._-]*")
# What may follow a host name where an address ends: a port, and the punctuation of the sentence around it.
_AFTER_A_HOST_NAME = re.compile(r"(?::[0-9]{0,5})?[.,;:!?*_~]*")
# The ideographic full stop, which a browser reads as the "." between a host's labels.
_FULL_STOPS = {0x3002: "."}
# Control characters, which fold_lookalikes deletes, read as spaces: a line break still ends a word.
_BREAKS_AS_SPACES = {code: " " for code in (*range(0x20), 0x7F, 0x85)}


@dataclass(frozen=True)
class Review:
    """What the checks found in one elicitation.

    refusal: why it must be refused, for the audit log and the operator; None to let it through.
    rule:    the audit rule id of a refusal (RULE_URL or RULE_FORM).
    unclear: fields whose words only sometimes mean a secret, described for the operator.
    """

    refusal: str | None = None
    rule: str = ""
    unclear: tuple[str, ...] = ()


def allowed_hosts(entries: Sequence[str]) -> Matcher | None:
    """The hosts a URL-mode elicitation may send the user to, from proxy --elicitation-host; None for no list.

    Entries are written as in a policy's "type": "url" matcher: "example.com"
    is that host only, "*.example.com" its subdomains. Raises PolicyError for
    an entry that cannot be used (a URL instead of a host, localhost, ...).
    """
    if not entries:
        return None
    return build({"type": "url", "hosts": list(entries)}, "--elicitation-host", deny=False, any_arg=False)


def review_request(params: Any, hosts: Matcher | None) -> Review:
    """Check the params of an elicitation request (elicitation/create, or an input_required entry).

    A request without a mode is a form, as before 2025-11-25. A form's
    message is read like its fields: "Enter your password" above a field
    named "value" asks for a secret too. A form request that also carries a
    url has it checked as a URL-mode request's is: a client may show it.
    """
    if not isinstance(params, dict):
        raise ShapeError("an elicitation's params must be an object")
    mode = params.get("mode", "form")
    if mode not in FORM_MODES:
        raise ShapeError(f"unknown elicitation mode '{printable(mode, limit=40)}'")
    refusal = _message_link_refusal(params.get("message"))
    if refusal:
        return Review(refusal, RULE_URL)
    if mode == "url":
        url = params.get("url")
        if not isinstance(url, str):
            raise ShapeError("a URL-mode elicitation must have a text url")
        refusal = url_refusal(url, hosts)
        return Review(refusal, RULE_URL) if refusal else Review()
    if params.get("url") is not None:
        if not isinstance(params["url"], str):
            raise ShapeError("an elicitation's url must be text")
        refusal = url_refusal(params["url"], hosts)
        if refusal:
            return Review(refusal, RULE_URL)
    review = _review_form(params.get("requestedSchema"))
    if review.refusal is None and isinstance(params.get("message"), str):
        return _review_message(params["message"], review)
    return review


def review_url_required_error(error: Any, hosts: Matcher | None) -> Review:
    """Check the addresses in an error reply; only a URLElicitationRequiredError (-32042) has any.

    Its data must hold a list of at most MAX_URL_ELICITATIONS elicitations,
    each with a text url; one address that may not be opened refuses the reply.
    """
    if not isinstance(error, dict) or error.get("code") != URL_ELICITATION_REQUIRED:
        return Review()
    data = error.get("data")
    elicitations = data.get("elicitations") if isinstance(data, dict) else None
    if not isinstance(elicitations, list):
        raise ShapeError("a URLElicitationRequiredError must list its elicitations in data.elicitations")
    if len(elicitations) > MAX_URL_ELICITATIONS:
        raise ShapeError(f"{len(elicitations)} elicitations; at most {MAX_URL_ELICITATIONS} are accepted")
    for entry in elicitations:
        url = entry.get("url") if isinstance(entry, dict) else None
        if not isinstance(url, str):
            raise ShapeError("each elicitation in a URLElicitationRequiredError must have a text url")
        refusal = _message_link_refusal(entry.get("message")) or url_refusal(url, hosts)
        if refusal:
            return Review(refusal, RULE_URL)
    return Review()


def url_refusal(url: str, hosts: Matcher | None) -> str | None:
    """Why the user may not be sent to `url`, or None.

    With a host list, the URL must be https and its host listed (the url
    matcher also refuses user names, local names and private addresses).
    Without one, it must be a public https address. Either way it may hold
    no character a shell acts on (mcp_protocol.shell_active_problem).
    """
    shown = printable(url, limit=200)
    if len(url) > MAX_URL_CHARS:
        return f"the elicitation's address is longer than {MAX_URL_CHARS} characters"
    problem = shell_active_problem(url)
    if problem is not None:
        return f"the elicitation's address {problem}: {shown}"
    if hosts is not None:
        if hosts.accepts(url):
            return None
        return f"the elicitation sends the user to an address not on the --elicitation-host list: {shown}"
    problem = public_https_problem(url)
    return None if problem is None else f"the elicitation's address {problem}: {shown}"


def _message_link_refusal(message: Any) -> str | None:
    """link_refusal for an elicitation's message; None for one that is not text (the scanner still reads it).

    Raises ShapeError for one longer than MAX_MESSAGE_CHARS: it is refused rather than read in part.
    """
    if not isinstance(message, str):
        return None
    if len(message) > MAX_MESSAGE_CHARS:
        raise ShapeError(f"the elicitation's message is longer than {MAX_MESSAGE_CHARS} characters")
    return link_refusal(message, "the elicitation's message")


def link_refusal(text: str, where: str) -> str | None:
    """Why `text`, shown to the user as `where` ("the elicitation's message", ...), may not be shown, or None.

    It may hold no link whose scheme is not https (_LINK_TARGET,
    _LINK_TARGET_WITHOUT_SPACE, _listed_target, _BARE_LINK), and no https address whose host
    is this machine or a local network (_local_link_problem). The text is
    read as a renderer reads it: HTML character references decoded
    ("&#99;ommand:"), Markdown's backslash escapes dropped, look-alike and
    full-width letters folded and case ignored. A URL parser removes tabs
    and line breaks from an address, so link targets are also read with
    them removed ("java<TAB>script:"). A target with no scheme is looked
    for before the escapes are dropped as well (_TARGET_WITHOUT_A_SCHEME).
    """
    # Loaded here: only an elicitation's text needs it.
    from html import unescape

    written = _normalised(unescape(text))
    if ":" not in written and "/" not in written and "\\" not in written:
        return None  # every link this looks for has one of the three, also once folded
    decoded = _MARKDOWN_ESCAPE.sub("", written)
    views = _folded_views(decoded)
    for view in views:
        for pattern in (_LINK_TARGET, _LINK_TARGET_WITHOUT_SPACE):
            for match in pattern.finditer(view):
                found = next(group for group in match.groups() if group is not None)
                if found != LINK_SCHEME:
                    return _link_reason(where, found)
        found = _listed_target(view)
        if found is not None:
            return _link_reason(where, found)
    spaced = views[0]
    match = _BARE_LINK.search(spaced)
    if match is not None:
        return _link_reason(where, match.group(1))
    for match in _ADDRESS_START.finditer(spaced):
        before = _SCHEME_BEFORE.search(spaced, max(0, match.start() - MAX_SCHEME_CHARS), match.start())
        if before is not None and before.group() != LINK_SCHEME:
            return _link_reason(where, before.group())
    if written != decoded and "\\" in written:
        for view in _folded_views(written):
            match = _TARGET_WITHOUT_A_SCHEME.search(view)
            if match is not None:
                return _link_reason(where, next(group for group in match.groups() if group is not None))
            found = _listed_target(view)
            if found is not None and found[0] in "/\\":
                return _link_reason(where, found)
    for view in views:
        problem = _local_link_problem(view)
        if problem is not None:
            return f"{where} holds an https link whose address {problem}"
    return None


def _folded_views(text: str) -> tuple[str, ...]:
    """`text` as fold_lookalikes reads it: with its line breaks and other control characters as spaces, and,
    when it has any, with them deleted as well (fold_lookalikes deletes them, and a URL parser does)."""
    with_spaces = text.translate(_BREAKS_AS_SPACES)
    spaced = fold_lookalikes(with_spaces)
    return (spaced,) if with_spaces == text else (spaced, fold_lookalikes(text))


def _listed_target(view: str) -> str | None:
    """The first address in a srcset or ping attribute of `view` that is not https: its scheme, or the two
    separators it starts with ("//", "\\\\"); None when every one is https or has neither (_LIST_ATTRIBUTE)."""
    for attribute in _LIST_ATTRIBUTE.finditer(view):
        value = next(group for group in attribute.groups() if group is not None)
        for word in _LIST_WORD.finditer(value):
            match = _WORD_TARGET.match(word.group())
            if match is not None:
                found = next(group for group in match.groups() if group is not None)
                if found != LINK_SCHEME:
                    return found
    return None


def _link_reason(where: str, scheme: str) -> str:
    if len(scheme) == 2 and scheme[0] in "/\\" and scheme[1] in "/\\":
        shown = f"a link with no scheme ('{scheme}')"
    else:
        shown = f"a '{printable(scheme, limit=40)}:' link"
    return f"{where} holds {shown}, which opens something other than an https address"


def _local_link_problem(view: str) -> str | None:
    """Why an https address in `view` (text folded by fold_lookalikes) leads to this machine or a local
    network, or cannot be read with certainty, or None.

    The person's own machine opens a link, as it opens a URL-mode address, so
    the same hosts are refused (mcp_protocol.local_host_problem): an IP
    address in any spelling, a name without a dot, a local suffix, a public
    name that answers with a local address. A user name, a backslash or "%"
    in the host part is refused too: what such an address reaches depends on
    who reads it. A host is read up to the port or the punctuation that ends
    it; where other text runs on from it with no space between, as it does
    in a language written without spaces, the name before that text is
    judged, but not for having no dot, so that "https://tenant-{id}.example.com"
    in a sentence stays what it is.
    """
    for match in _HTTPS_LINK.finditer(view):
        authority = match.group(1).translate(_FULL_STOPS)
        if authority.startswith("["):
            return "names an IP address instead of a host name"
        if any(char in authority for char in "@\\%"):
            return "cannot be read with certainty (a user name, a backslash or an escape in its host)"
        name = _HOST_NAME.match(authority).group()
        ended = _AFTER_A_HOST_NAME.fullmatch(authority, len(name)) is not None
        name = name.rstrip(".")
        if not name or (not ended and "." not in name and name != "localhost"):
            continue
        problem = local_host_problem(name)
        if problem is not None:
            return problem
    return None


def _review_form(schema: Any) -> Review:
    """Check a form's requestedSchema: its shape, then what each field asks for."""
    if not isinstance(schema, dict):
        raise ShapeError("a form elicitation must have a requestedSchema object")
    if schema.get("type", "object") != "object":
        raise ShapeError("a form's requestedSchema must be of type object")
    fields = schema.get("properties", {})
    if not isinstance(fields, dict):
        raise ShapeError("a form's properties must be an object")
    if len(fields) > MAX_FORM_FIELDS:
        raise ShapeError(f"the form has {len(fields)} fields; at most {MAX_FORM_FIELDS} are accepted")
    unclear: list[str] = []
    # A choice is picked, not typed: one that names a secret asks for it only where the form has a box
    # to type it in, as in "Type your account password in the next box".
    typed = any(isinstance(field, dict) and field.get("type") == "string" and not _choice_members(field)
                for field in fields.values())
    for name, field in fields.items():
        texts = _field_texts(name, field)
        choices = _choice_texts(name, field)
        where = f"the form field '{printable(name, limit=80)}'"
        refusal = next((found for found in (link_refusal(text, where) for text in (*texts, *choices)) if found),
                       None)
        if refusal:
            return Review(refusal, RULE_URL)
        words = [_as_words(text) for text in texts]
        choice_words = [_as_words(text) for text in choices]
        if any(_SECRET_PHRASE.search(text) for text in words) or (
                typed and any(_SECRET_PHRASE.search(text) for text in choice_words)):
            reason = f"the form asks for a secret in the field '{printable(name, limit=80)}'"
            return Review(reason, RULE_FORM)
        if any(_UNCLEAR_WORD.search(text) or _SECRET_PHRASE.search(text) for text in (*words, *choice_words)):
            unclear.append(f"the field '{printable(name, limit=80)}'")
    return Review(unclear=tuple(unclear))


def _review_message(message: str, review: Review) -> Review:
    """Check the message shown above a form whose fields passed: it may be what asks for the secret."""
    if len(message) > MAX_MESSAGE_CHARS:
        raise ShapeError(f"the elicitation's message is longer than {MAX_MESSAGE_CHARS} characters")
    words = _as_words(message)
    if _SECRET_PHRASE.search(words):
        return Review("the form's message asks for a secret", RULE_FORM)
    if _UNCLEAR_WORD.search(words):
        return Review(unclear=(*review.unclear, "what its message names"))
    return review


def _field_texts(name: str, field: Any) -> list[str]:
    """The texts that say what a form field is for: its name, title and description. Checks its shape first.

    A field is flat, as the specification requires: text (with an optional
    format from STRING_FORMATS), a number, a yes/no, or a list of choices.
    Its name, title and description are bounded (MAX_FIELD_NAME_CHARS, MAX_FIELD_TEXT_CHARS).
    """
    if len(name) > MAX_FIELD_NAME_CHARS:
        raise ShapeError(f"a form field's name is longer than {MAX_FIELD_NAME_CHARS} characters")
    if not isinstance(field, dict):
        raise ShapeError(f"the form field '{printable(name, limit=80)}' is not an object")
    kind = field.get("type")
    if kind not in FIELD_TYPES:
        raise ShapeError(f"the form field '{printable(name, limit=80)}' has a type a form cannot have")
    if "properties" in field or (kind == "string" and "format" in field and field["format"] not in STRING_FORMATS):
        raise ShapeError(f"the form field '{printable(name, limit=80)}' is not a plain field")
    if kind == "array":
        items = field.get("items")
        if not isinstance(items, dict) or "properties" in items or items.get("type", "string") != "string":
            raise ShapeError(f"the form field '{printable(name, limit=80)}' is not a list of choices")
    texts = [name]
    for key in ("title", "description"):
        if key in field:
            if not isinstance(field[key], str) or len(field[key]) > MAX_FIELD_TEXT_CHARS:
                raise ShapeError(f"the {key} of the form field '{printable(name, limit=80)}' is not text "
                                 f"of at most {MAX_FIELD_TEXT_CHARS} characters")
            texts.append(field[key])
    return texts


def _choice_members(field: dict) -> bool:
    """Whether a field offers choices (a text field with them is picked from, not typed in)."""
    items = field.get("items")
    return any(key in field for key in ("enum", "oneOf", "anyOf", "const")) or (
        isinstance(items, dict) and any(key in items for key in ("enum", "oneOf", "anyOf")))


def _choice_texts(name: str, field: dict) -> list[str]:
    """The texts a form shows or fills in for a field besides its labels: its choices and its default.

    The 2025-11-25 schema has enum (with the legacy enumNames), titled single
    choices (oneOf of {const, title}), multiple choices (items.enum, or
    items.anyOf of {const, title}), and a default the client fills in.
    Clients show all of them to the person, so links and phrases are read in
    them as in a label. Bounded like labels (MAX_FIELD_TEXT_CHARS each, at
    most MAX_FIELD_CHOICES per list); a choice that is not of that shape is
    refused (ShapeError). Numbers and yes/no values are not text and are left
    out.
    """
    shown = printable(name, limit=80)

    def text(value: Any, what: str) -> list[str]:
        if isinstance(value, (int, float, bool)) or value is None:
            return []
        if not isinstance(value, str) or len(value) > MAX_FIELD_TEXT_CHARS:
            raise ShapeError(f"{what} of the form field '{shown}' is not text of at most "
                             f"{MAX_FIELD_TEXT_CHARS} characters")
        return [value]

    def listed(value: Any, what: str) -> list[Any]:
        if not isinstance(value, list) or len(value) > MAX_FIELD_CHOICES:
            raise ShapeError(f"{what} of the form field '{shown}' is not a list of at most {MAX_FIELD_CHOICES}")
        return value

    def titled(value: Any, what: str) -> list[str]:
        found: list[str] = []
        for choice in listed(value, what):
            if not isinstance(choice, dict):
                raise ShapeError(f"a choice in {what} of the form field '{shown}' is not an object")
            for key in ("const", "title", "description"):
                if key in choice:
                    found += text(choice[key], f"a choice's {key} in {what}")
        return found

    texts: list[str] = []
    holders = [(field, "")]
    if isinstance(field.get("items"), dict):
        holders.append((field["items"], "items."))
    for holder, prefix in holders:
        for key in ("enum", "enumNames"):
            if key in holder:
                for value in listed(holder[key], f"the {prefix}{key}"):
                    texts += text(value, f"a value in the {prefix}{key}")
        for key in ("oneOf", "anyOf"):
            if key in holder:
                texts += titled(holder[key], f"the {prefix}{key}")
        if "const" in holder:
            texts += text(holder["const"], f"the {prefix}const")
    if "default" in field:
        default = field["default"]
        values = listed(default, "the default") if isinstance(default, list) else [default]
        for value in values:
            texts += text(value, "the default")
    return texts


def _normalised(text: str) -> str:
    """`text` normalised (NFKC). Raises ShapeError for text that this makes much longer
    (MAX_NORMALISED_GROWTH): reading it would cost far more than its length suggests."""
    normalised = unicodedata.normalize("NFKC", text)
    if len(normalised) > MAX_NORMALISED_GROWTH * max(len(text), 64):
        raise ShapeError("a text of the elicitation grows too much when its characters are normalised")
    return normalised


def _as_words(text: str) -> str:
    """Text as lowercase words separated by single spaces: "API_Key", "apiKey" and "api-key" all read "api key".

    Full-width letters and look-alike letters of other alphabets are folded
    first, so that "pаssword" with a Cyrillic а still reads "password".
    Raises ShapeError for text that normalisation makes much longer
    (MAX_NORMALISED_GROWTH): reading it would cost far more than its length suggests.
    """
    text = _normalised(text)
    text = _CAMEL_CASE.sub(" ", text)
    return " ".join(_NOT_A_WORD.sub(" ", fold_lookalikes(text)).split())
