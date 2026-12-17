"""Strict JSON reading, shared by the library and the commands.

Python's json module reads more than JSON allows, and each extra is a way for
a file or a message to mean something other than what a person reading it
sees, or to make reading it slow:

  * NaN and Infinity are read as numbers (JSON has no such words);
  * 1e999 is read as infinity, which cannot be written back as JSON;
  * of two equal keys in one object, the last is kept without a word, so a
    second "run_shell": "allow" further down a file replaces the first;
  * an integer of any length is read, and the work grows with the square
    of its length (Python 3.11 and later refuse past 4300 digits; 3.10 does not).

The hooks here refuse all of them by raising ValueError, which each caller
turns into its own kind of error (a PolicyError, a CommandError, a
malformed hook event, a state file read as damaged).
"""

from __future__ import annotations

import json
import math
from typing import Any

from .errors import CommandError
from .policy_errors import json_error_message, quoted
from .textutil import printable

# Python 3.11 and later refuse to read an integer of more digits than this. The
# same limit is applied on 3.10, so that a file reads the same everywhere.
MAX_INT_DIGITS = 4300


class RepeatedKeyError(ValueError):
    """A key that appears twice in one JSON object (`key`)."""

    def __init__(self, key: str) -> None:
        super().__init__(f"the key {quoted(key, limit=60)} appears twice in one object")
        self.key = key


def bounded_int(text: str) -> int:
    """json's parse_int: an integer, unless it has more digits than MAX_INT_DIGITS (then ValueError).

    The digits are counted here, before int() sees them, so that the answer
    does not depend on the interpreter's own limit (none before 3.10.7, or
    when it is turned off).
    """
    if len(text) - text.startswith("-") > MAX_INT_DIGITS:
        raise ValueError(f"a number with more than {MAX_INT_DIGITS} digits")
    return int(text)


def finite_float(text: str) -> float:
    """json's parse_float: a number, unless it is too large for one (1e999 would become infinity)."""
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(f"{text[:20]} is too large for a number")
    return value


def no_constant(name: str) -> Any:
    """json's parse_constant: NaN, Infinity and -Infinity are not JSON."""
    raise ValueError(f"{name} is not valid JSON")


def unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """json's object_pairs_hook: one object, or RepeatedKeyError for a key that appears twice in it."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise RepeatedKeyError(key)
        result[key] = value
    return result


# The deepest nesting of arrays and objects a JSON text may have. CPython 3.12 and 3.13 stop their C reader at a
# count of their own (3,000 on Windows, 10,000 elsewhere) and an older one at the recursion limit; 3.14 bounds it
# by the room left on the stack, which on Linux reads 100,000 levels. Every caller counts on absurd nesting being
# refused when it is read, so the bound is this module's own, the same on every version (that of Windows).
MAX_JSON_DEPTH = 3_000


def loads(text: str | bytes) -> Any:
    """Parse strict JSON with every hook above. Raises ValueError (or RecursionError for absurd nesting)."""
    value = json.loads(text, object_pairs_hook=unique_keys, parse_int=bounded_int, parse_float=finite_float,
                       parse_constant=no_constant)
    opening = (b"[", b"{") if isinstance(text, (bytes, bytearray)) else ("[", "{")
    # Nesting deeper than the bound needs more opening brackets than that: most texts are not looked at again.
    if text.count(opening[0]) + text.count(opening[1]) > MAX_JSON_DEPTH and _deeper_than(value, MAX_JSON_DEPTH):
        raise RecursionError(f"arrays and objects nested more than {MAX_JSON_DEPTH} deep")
    return value


def _deeper_than(value: Any, limit: int) -> bool:
    """Whether arrays and objects nest more than `limit` deep in a parsed value (without recursion)."""
    stack = [(value, 1)] if isinstance(value, (dict, list)) else []
    while stack:
        item, depth = stack.pop()
        if depth > limit:
            return True
        for child in item.values() if isinstance(item, dict) else item:
            if isinstance(child, (dict, list)):
                stack.append((child, depth + 1))
    return False


# Characters that some programs read as the end of a line and others do not: the line and paragraph
# separators (which JavaScript's own grammar ends a line at), next line, vertical tab and form feed.
_DOUBTFUL_LINE_ENDS = "  \x85\x0b\x0c"


def without_comments(text: str) -> str:
    """JSON with comments (JSONC, as VS Code writes its files) as plain JSON text of the same length.

    A `//` comment up to the end of its line and a `/* */` comment become
    spaces, and so does a comma that only a `}` or `]` follows (a trailing
    comma). Line breaks stay, so a line and a column of the result are those
    of the file. Nothing else is forgiven: what is left is read by `loads`
    with every hook above. One pass over the text; inside a string nothing
    is a comment. Raises ValueError for a `/* */` comment that is not closed.

    A `//` comment ends at a line feed, alone or after a carriage return, and
    nowhere else. Readers do not agree about the other characters that can
    end a line (_DOUBTFUL_LINE_ENDS, and a carriage return on its own): one
    that ends the comment there reads what follows as JSON, one that does
    not reads it as comment, and `"ok": {...}, // note<U+2028>"evil": {...}`
    then holds a server for the one and none for the other. A file with one
    of them inside a `//` comment is not read with certainty, so it is not
    read: ValueError. Elsewhere they are no white space of JSON, which `loads`
    refuses, or they are inside a string or a `/* */` comment, whose end is
    not in doubt.
    """
    out = list(text)
    index, size = 0, len(text)
    last = ""  # the last character outside strings, comments and white space
    comma = -1  # where a comma stands that may still turn out to be a trailing one
    while index < size:
        char = text[index]
        if char == '"':
            index += 1
            while index < size and text[index] != '"':
                index += 2 if text[index] == "\\" else 1
            index += 1
            last, comma = '"', -1
        elif char == "/" and text[index + 1:index + 2] == "/":
            end = index
            while end < size and text[end] not in "\r\n":
                if text[end] in _DOUBTFUL_LINE_ENDS:
                    raise ValueError("a // comment holds a character that some readers take for the end of a line")
                end += 1
            if text[end:end + 1] == "\r" and text[end + 1:end + 2] != "\n":
                raise ValueError("a // comment ends at a carriage return with no line feed after it")
            out[index:end] = " " * (end - index)
            index = end
        elif char == "/" and text[index + 1:index + 2] == "*":
            end = text.find("*/", index + 2)
            if end == -1:
                raise ValueError("a /* comment that is not closed")
            for at in range(index, end + 2):
                if text[at] not in "\r\n":
                    out[at] = " "
            index = end + 2
        else:
            if char not in " \t\r\n":
                if char in "}]" and comma != -1:
                    out[comma] = " "
                # A comma with no value before it ("[,]") is no trailing comma: it stays, and is refused.
                comma = index if char == "," and last not in ("", "[", "{", ",", ":") else -1
                last = char
            index += 1
    return "".join(out)


def strict_loads(text: str, label: str) -> Any:
    """Parse strict JSON, or raise ValueError with a message for a person that starts with `label`.

    A syntax error names the line and column, shows the line with a caret,
    and adds a hint for the common mistakes (policy_errors.json_error_message).
    """
    try:
        return loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(json_error_message(label, exc)) from exc
    except RepeatedKeyError as exc:
        raise ValueError(f"{label}: {exc}") from exc
    except (ValueError, RecursionError) as exc:  # absurd nesting, a huge number, NaN
        raise ValueError(f"{label}: not valid JSON ({printable(exc, limit=100)})") from exc


def strict_json(text: str, label: str) -> Any:
    """Parse strict JSON (strict_loads), or raise CommandError saying what is wrong and where.

    Refused: a repeated key, NaN and Infinity, a number too large to be one
    (1e999), and integers longer than MAX_INT_DIGITS. A syntax error names
    the line and column, shows the line with a caret, and adds a hint for the
    common mistakes.
    """
    try:
        return strict_loads(text, label)
    except ValueError as exc:
        raise CommandError(str(exc)) from exc
