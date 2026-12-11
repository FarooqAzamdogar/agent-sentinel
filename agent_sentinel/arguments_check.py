"""Arguments that two programs can read differently (0.35).

A call's arguments are checked as the firewall parsed them, and a server reads
them with a parser of its own. "Oops!... I Parsed It Again" (arXiv 2611.30624,
23 Nov 2026) found 43 of 55 parser pairs reading at least one input
differently: a key repeated, or written in another case or with a NUL in it,
that the checker read as one argument and the server as another; an integer
above 2^53, which a JavaScript server reads with other digits; and JSON text
inside a string argument, which a tool parses again on its own, where a model
copied the repeated keys the call itself no longer had (Attack D).

The proxy already forwards what it parsed, written anew, never the bytes it
was sent, so a key repeated in the call itself reaches the server once, as it
was checked. What is left, and what this module finds:

* two keys of one object that are the same name to a looser reader: equal
  after NFKC, case folding and the removal of control and format characters
  ("path" and "Path", "path" and "path\\u0000"), or one key that holds a
  control character at all (rule args.key_variant);
* an integer whose size is above 2^53 - 1 (rule args.unsafe_integer);
* in a string that holds a JSON object or array (at most MAX_EMBEDDED_CHARS,
  and at most MAX_EMBEDDED of them in a call): a repeated key, NaN or
  Infinity, or one of the two above (rule args.embedded_json). Text that is
  not JSON is ordinary text. What such a string decodes to is also given to
  the secret guard (`embedded_values`), whose patterns do not read JSON
  escapes ("\\u0067hp_...").

The walk is bounded (MAX_NODES values); past it nothing more is looked at.
"""

from __future__ import annotations

import json
import unicodedata
from typing import Any, Iterator, NamedTuple

RULE_KEY_VARIANT = "args.key_variant"
RULE_UNSAFE_INTEGER = "args.unsafe_integer"
RULE_EMBEDDED_JSON = "args.embedded_json"

SAFE_INTEGER = 2**53 - 1  # Number.MAX_SAFE_INTEGER: the largest integer every JSON reader keeps exactly
MAX_EMBEDDED_CHARS = 64 * 1024
MAX_EMBEDDED = 32
MAX_NODES = 100_000


class Ambiguity(NamedTuple):
    rule: str
    what: str  # for the reason: which keys or which number (shown bounded)


def _plain_key(key: str) -> str:
    """A key as a loose reader may take it: NFKC, case folded, without control and format characters."""
    folded = unicodedata.normalize("NFKC", key).casefold()
    return "".join(char for char in folded if not (char < " " or char == "\x7f" or unicodedata.category(char) == "Cf"))


def _shown(key: str) -> str:
    return ascii(key[:40])


def _walk(value: Any) -> Iterator[Any]:
    """Every value inside `value`, itself included, at most MAX_NODES of them."""
    stack, seen = [value], 0
    while stack and seen < MAX_NODES:
        item = stack.pop()
        seen += 1
        yield item
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)


def _in_values(value: Any) -> Ambiguity | None:
    """A key variant or an unsafe integer anywhere in an already parsed value."""
    for item in _walk(value):
        if isinstance(item, dict):
            plain: dict[str, str] = {}
            for key in item:
                if not isinstance(key, str):
                    continue
                if any(char < " " or char == "\x7f" for char in key):
                    return Ambiguity(RULE_KEY_VARIANT, f"the key {_shown(key)} holds a control character")
                other = plain.setdefault(_plain_key(key), key)
                if other != key:
                    return Ambiguity(RULE_KEY_VARIANT,
                                     f"the keys {_shown(other)} and {_shown(key)} are one name in two spellings")
        elif isinstance(item, int) and not isinstance(item, bool) and abs(item) > SAFE_INTEGER:
            digits = str(item)
            shown = digits if len(digits) <= 30 else f"{digits[:27]}... ({len(digits)} digits)"
            return Ambiguity(RULE_UNSAFE_INTEGER, f"the integer {shown} is larger than 2^53, which a JavaScript "
                                                  "reader does not keep exactly")
    return None


class _Embedded(NamedTuple):
    value: Any
    problem: str | None  # a repeated key or a NaN or Infinity in the text


def _parsed(text: str) -> _Embedded | None:
    """A string that holds a JSON object or array, parsed; None for any other text."""
    stripped = text.strip()
    if len(stripped) < 2 or len(stripped) > MAX_EMBEDDED_CHARS or stripped[0] not in "{[":
        return None
    problems: list[str] = []

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        keys = [key for key, _ in items]
        if len(set(keys)) < len(keys) and not problems:
            repeated = next(key for key in keys if keys.count(key) > 1)
            problems.append(f"the key {_shown(repeated)} is given twice")
        return dict(items)

    def constant(name: str) -> None:
        if not problems:
            problems.append(f"it holds {name}, which is not JSON")
        return None

    try:
        value = json.loads(stripped, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, RecursionError):
        return None
    return _Embedded(value, problems[0] if problems else None)


def _embedded(value: Any) -> list[_Embedded]:
    found: list[_Embedded] = []
    for item in _walk(value):
        if isinstance(item, str) and item.lstrip()[:1] in ("{", "["):
            parsed = _parsed(item)
            if parsed is not None:
                found.append(parsed)
                if len(found) >= MAX_EMBEDDED:
                    break
    return found


def embedded_values(arguments: Any) -> list[Any]:
    """What the strings of `arguments` that hold JSON decode to (for the secret guard)."""
    return [item.value for item in _embedded(arguments)]


def ambiguity(arguments: Any) -> Ambiguity | None:
    """The first reason two readers may take these arguments differently; None for none."""
    found = _in_values(arguments)
    if found is not None:
        return found
    for item in _embedded(arguments):
        if item.problem is not None:
            return Ambiguity(RULE_EMBEDDED_JSON, f"a string argument holds JSON in which {item.problem}")
        inside = _in_values(item.value)
        if inside is not None:
            return Ambiguity(RULE_EMBEDDED_JSON, f"a string argument holds JSON in which {inside.what}")
    return None
