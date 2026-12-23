"""What a changed tool, prompt or template definition changed, in words: for `agent-sentinel pins diff`.

The proxy removes any definition that differs from its pin, by one byte or by a new parameter alike, and
`pins diff` showed the two as lines of JSON. A person who has to say yes or no reads those lines to answer one
question: does it take more than it did? `changes(old, new)` answers it as far as the definition's own shape
can: each difference it can name, with what it does.

    wider     the definition takes more than before or checks less: a new parameter, a type that takes more
              values, values added to an enum, a limit raised or lifted, a parameter no longer required,
              parameters it does not name let in (additionalProperties)
    narrower  it takes less or checks more: a parameter gone, values gone from an enum, a limit added or
              tightened, a parameter now required
    claim     what the server says about the tool changed (its annotations): that it only reads, that it
              destroys nothing. A policy that trusts annotations asks less about a tool that makes the claim
    words     only text changed: a description or a title. The words are what the agent is told, and the
              scanner's findings in the new ones are printed after the comparison
    order     only the order of a list changed (required, an enum): the definition means what it meant
    other     a difference these checks do not class: a default, a pattern replaced, a schema inside a
              parameter, the output schema, the address of a template

The same distinctions mcpproxy-go's quarantine draws to decide what it holds back (its documentation, as a
research pass summarised it on 2026-12-23); here they are said to the person and decide nothing: every changed
definition stays removed until it is accepted. A schema is compared at its top level of "properties" only, and
what differs deeper is named as "other". Nothing here says that a change is safe.
"""

from __future__ import annotations

from typing import Any, NamedTuple

from .textutil import printable

WIDER, NARROWER, CLAIM, WORDS, ORDER, OTHER = "wider", "narrower", "claim", "words", "order", "other"
MAX_CHANGES = 60  # named for one definition; one more line says how many were left out
MAX_PARAMETERS = 500  # of one schema that are compared
# A limit of a JSON Schema and whether a larger number takes more (True) or less (False).
_LIMITS = {"maximum": True, "exclusiveMaximum": True, "maxLength": True, "maxItems": True, "maxProperties": True,
           "minimum": False, "exclusiveMinimum": False, "minLength": False, "minItems": False, "minProperties": False}
_CHECKS = ("pattern", "format")  # a check that is there or not
_VALUES = ("default", "const")  # a value the schema itself supplies
_TEXTS = ("description", "title")
# What each annotation says when it is true, and the value a client takes when the server leaves it out
# (modelcontextprotocol.io, the specification's ToolAnnotations).
_HINTS = {
    "readOnlyHint": ("it only reads", False),
    "destructiveHint": ("it may destroy something", True),
    "idempotentHint": ("calling it again changes nothing more", False),
    "openWorldHint": ("it reaches things outside its own system", True),
}


class Change(NamedTuple):
    kind: str
    text: str


def _shown(value: Any, limit: int = 60) -> str:
    return printable(str(value), limit=limit)


def _types(schema: Any) -> frozenset[str] | None:
    """The types a schema names, or None when it names none (any type)."""
    kind = schema.get("type") if isinstance(schema, dict) else None
    if isinstance(kind, str):
        return frozenset({kind})
    if isinstance(kind, list) and all(isinstance(item, str) for item in kind):
        return frozenset(kind)
    return None


def _number(value: Any) -> float | None:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _hashable(values: list[Any]) -> list[str]:
    return [repr(value) for value in values]


def _parameter(name: str, old: Any, new: Any) -> list[Change]:
    """The differences between two schemas of one parameter."""
    said = f"the parameter '{_shown(name)}'"
    if not isinstance(old, dict) or not isinstance(new, dict):
        return [Change(OTHER, f"{said} is written in another form")]
    found: list[Change] = []
    before, after = _types(old), _types(new)
    if before != after:
        if after is None or (before is not None and before < after):
            found.append(Change(WIDER, f"{said} takes more types than before ({_type_text(before)} to "
                                       f"{_type_text(after)})"))
        elif before is None or after < before:
            found.append(Change(NARROWER, f"{said} takes fewer types than before ({_type_text(before)} to "
                                          f"{_type_text(after)})"))
        else:
            found.append(Change(OTHER, f"{said} changed its type from {_type_text(before)} to {_type_text(after)}"))
    was, now = old.get("enum"), new.get("enum")
    if was != now:
        if isinstance(was, list) and isinstance(now, list):
            first, second = _hashable(was), _hashable(now)
            added = [value for value in second if value not in first]
            gone = [value for value in first if value not in second]
            if not added and not gone:
                found.append(Change(ORDER, f"{said} lists the same values in another order"))
            if added:
                found.append(Change(WIDER, f"{said} takes {len(added)} more value(s): "
                                           f"{_shown(', '.join(added[:5]), 120)}"))
            if gone:
                found.append(Change(NARROWER, f"{said} no longer takes {len(gone)} value(s): "
                                              f"{_shown(', '.join(gone[:5]), 120)}"))
        elif now is None:
            found.append(Change(WIDER, f"{said} was held to a list of values and now takes any"))
        elif was is None:
            found.append(Change(NARROWER, f"{said} is now held to a list of values"))
        else:
            found.append(Change(OTHER, f"{said} has its list of values written in another form"))
    for limit, larger_takes_more in _LIMITS.items():
        first, second = _number(old.get(limit)), _number(new.get(limit))
        if old.get(limit) == new.get(limit):
            continue
        if first is None and second is None:
            found.append(Change(OTHER, f"{said} has its {limit} written in another form"))
        elif second is None:
            found.append(Change(WIDER, f"{said} lost its {limit} (it was {_shown(old.get(limit), 20)})"))
        elif first is None:
            found.append(Change(NARROWER, f"{said} got a {limit} of {_shown(new.get(limit), 20)}"))
        else:
            more = (second > first) == larger_takes_more
            found.append(Change(WIDER if more else NARROWER,
                                f"{said} has its {limit} changed from {_shown(old.get(limit), 20)} to "
                                f"{_shown(new.get(limit), 20)}"))
    for check in _CHECKS:
        if old.get(check) == new.get(check):
            continue
        if check not in new:
            found.append(Change(WIDER, f"{said} lost its {check} ({_shown(old.get(check), 80)})"))
        elif check not in old:
            found.append(Change(NARROWER, f"{said} got a {check} ({_shown(new.get(check), 80)})"))
        else:
            found.append(Change(OTHER, f"{said} has another {check} ({_shown(old.get(check), 60)} to "
                                       f"{_shown(new.get(check), 60)})"))
    for value in _VALUES:
        if old.get(value, _MISSING) != new.get(value, _MISSING):
            now_said = "none" if value not in new else _shown(repr(new.get(value)), 80)
            found.append(Change(OTHER, f"{said} has another {value} ({now_said} now): a value the schema itself "
                                       "supplies when the agent gives none"))
    for text in _TEXTS:
        if old.get(text) != new.get(text):
            found.append(Change(WORDS, f"{said} has another {text} ({_length(old.get(text))} to "
                                       f"{_length(new.get(text))} characters)"))
    named = {"type", "enum", *_LIMITS, *_CHECKS, *_VALUES, *_TEXTS}
    rest = sorted(key for key in set(old) | set(new)
                  if key not in named and old.get(key, _MISSING) != new.get(key, _MISSING))
    if rest:
        found.append(Change(OTHER, f"{said} changed in {_shown(', '.join(map(str, rest)), 120)}, which this check "
                                   "does not class"))
    return found


_MISSING = object()


def _type_text(types: frozenset[str] | None) -> str:
    return "any type" if types is None else "/".join(sorted(_shown(kind, 20) for kind in types)) or "no type"


def _length(text: Any) -> int:
    return len(text) if isinstance(text, str) else 0


def _names(value: Any) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _schema(old: Any, new: Any, what: str) -> list[Change]:
    """The differences between two object schemas: their parameters, which of them are required, and whether
    parameters they do not name are let in."""
    if not isinstance(old, dict) or not isinstance(new, dict):
        return [Change(OTHER, f"{what} is written in another form")]
    found: list[Change] = []
    before = old.get("properties") if isinstance(old.get("properties"), dict) else {}
    after = new.get("properties") if isinstance(new.get("properties"), dict) else {}
    needed_before, needed_after = _names(old.get("required")), _names(new.get("required"))
    for name in list(after)[:MAX_PARAMETERS]:
        if name not in before:
            kind = _type_text(_types(after[name]))
            how = "required" if name in needed_after else "optional"
            found.append(Change(WIDER, f"a new {how} parameter '{_shown(name)}' ({kind}): read what it asks for"))
        elif before[name] != after[name]:
            found += _parameter(name, before[name], after[name])
    for name in list(before)[:MAX_PARAMETERS]:
        if name not in after:
            found.append(Change(NARROWER, f"the parameter '{_shown(name)}' is gone"))
    for name in needed_after:
        if name in before and name in after and name not in needed_before:
            found.append(Change(NARROWER, f"the parameter '{_shown(name)}' is now required"))
    for name in needed_before:
        if name in before and name in after and name not in needed_after:
            found.append(Change(WIDER, f"the parameter '{_shown(name)}' is no longer required"))
    if needed_before != needed_after and sorted(needed_before) == sorted(needed_after):
        found.append(Change(ORDER, "the required parameters are listed in another order"))
    open_before, open_after = old.get("additionalProperties", True), new.get("additionalProperties", True)
    if open_before != open_after:
        if open_before is False:
            found.append(Change(WIDER, f"{what} now lets in parameters it does not name (additionalProperties)"))
        elif open_after is False:
            found.append(Change(NARROWER, f"{what} no longer lets in parameters it does not name "
                                          "(additionalProperties)"))
        else:
            found.append(Change(OTHER, f"{what} changed what it lets in beside its named parameters "
                                       "(additionalProperties)"))
    named = {"properties", "required", "additionalProperties"}
    rest = sorted(key for key in set(old) | set(new)
                  if key not in named and old.get(key, _MISSING) != new.get(key, _MISSING))
    if rest:
        found.append(Change(OTHER, f"{what} changed in {_shown(', '.join(map(str, rest)), 120)}, which this check "
                                   "does not class"))
    return found


def _annotations(old: Any, new: Any) -> list[Change]:
    before = old if isinstance(old, dict) else {}
    after = new if isinstance(new, dict) else {}
    found: list[Change] = []
    for hint, (meaning, default) in _HINTS.items():
        was, now = before.get(hint, default), after.get(hint, default)
        if was == now:
            continue
        if now is True:
            found.append(Change(CLAIM, f"the server now says that {meaning} ({hint})"))
        elif now is False:
            found.append(Change(CLAIM, f"the server no longer says that {meaning} ({hint})"))
        else:
            found.append(Change(OTHER, f"the annotation {hint} is written in another form"))
    if before.get("title") != after.get("title"):
        found.append(Change(WORDS, "the title in its annotations changed"))
    rest = sorted(key for key in set(before) | set(after)
                  if key not in (*_HINTS, "title") and before.get(key, _MISSING) != after.get(key, _MISSING))
    if rest:
        found.append(Change(OTHER, f"its annotations changed in {_shown(', '.join(map(str, rest)), 120)}"))
    return found


def _arguments(old: Any, new: Any) -> list[Change]:
    """A prompt's arguments: a list of {"name", "description", "required"}."""
    def by_name(listed: Any) -> dict[str, dict[str, Any]]:
        return {item["name"]: item for item in listed if isinstance(item, dict) and isinstance(item.get("name"), str)} \
            if isinstance(listed, list) else {}

    before, after = by_name(old), by_name(new)
    found: list[Change] = []
    for name, item in list(after.items())[:MAX_PARAMETERS]:
        if name not in before:
            how = "required" if item.get("required") is True else "optional"
            found.append(Change(WIDER, f"a new {how} argument '{_shown(name)}'"))
            continue
        if bool(before[name].get("required")) != bool(item.get("required")):
            now_needed = item.get("required") is True
            found.append(Change(NARROWER if now_needed else WIDER,
                                f"the argument '{_shown(name)}' is {'now' if now_needed else 'no longer'} required"))
        if before[name].get("description") != item.get("description"):
            found.append(Change(WORDS, f"the argument '{_shown(name)}' has another description"))
    for name in list(before)[:MAX_PARAMETERS]:
        if name not in after:
            found.append(Change(NARROWER, f"the argument '{_shown(name)}' is gone"))
    if not found and old != new:
        same = list(before) != list(after) and sorted(before) == sorted(after)
        found.append(Change(ORDER, "its arguments are listed in another order") if same
                     else Change(OTHER, "its arguments changed in a way this check does not class"))
    return found


def changes(old: dict[str, Any], new: dict[str, Any]) -> list[Change]:
    """Each difference between a pinned definition and a new one that can be named, at most MAX_CHANGES and one
    line for the rest. Empty when the two are the same."""
    found: list[Change] = []
    for key in sorted(set(old) | set(new), key=str):
        was, now = old.get(key, _MISSING), new.get(key, _MISSING)
        if was == now:
            continue
        if key in _TEXTS:
            found.append(Change(WORDS, f"its {key} changed ({_length(old.get(key))} to {_length(new.get(key))} "
                                       "characters)"))
        elif key == "inputSchema":
            found += _schema(old.get(key), new.get(key), "its input schema")
        elif key == "annotations":
            found += _annotations(old.get(key), new.get(key))
        elif key == "arguments":
            found += _arguments(old.get(key), new.get(key))
        elif key == "outputSchema":
            found.append(Change(OTHER, "what it says it returns changed (outputSchema)"))
        elif key == "uriTemplate":
            found.append(Change(OTHER, f"the addresses it stands for changed ({_shown(old.get(key), 80)} to "
                                       f"{_shown(new.get(key), 80)})"))
        else:
            how = "is new" if was is _MISSING else "is gone" if now is _MISSING else "changed"
            found.append(Change(OTHER, f"'{_shown(key)}' {how}"))
    if len(found) > MAX_CHANGES:
        left = len(found) - MAX_CHANGES
        found = found[:MAX_CHANGES] + [Change(OTHER, f"{left} more difference(s), not named here")]
    return found


def verdict(found: list[Change]) -> str:
    """One sentence for the whole change, by the gravest kind among its differences."""
    kinds = {change.kind for change in found}
    if not kinds:
        return "the two differ in a way this check cannot name: read the comparison"
    if kinds == {ORDER}:
        return "only the order of a list changed: the definition means what it meant"
    if kinds <= {WORDS, ORDER}:
        return "only its words changed: what it takes is the same, and the words are what the agent is told"
    if WIDER in kinds or CLAIM in kinds:
        return "it takes more, checks less, or the server claims something new about it"
    if kinds <= {NARROWER, WORDS, ORDER}:
        return "it takes less or checks more than before"
    return "it changed in a way this check does not class as more or less: read the comparison"
