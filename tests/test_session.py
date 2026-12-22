"""Tests for session.py: labels, marks, and the two session stores.

The file store is what hook mode relies on, one process per check, so most
tests here are about it failing closed: a session file that is missing,
damaged, swapped or shrunk must count as "every mark set".
"""

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings
from pathlib import Path
from unittest import mock

import support
from agent_sentinel import Firewall, Policy, session
from agent_sentinel.session import (
    FileSessionStore,
    Mark,
    MemorySessionStore,
    SessionMarks,
    SessionStateError,
    is_label,
    labels_from_annotations,
)

# A character that takes twelve characters of a file written in ASCII: the most one character can take.
WIDEST = "\U0001F600"


def hashes(kind, count):
    """`count` different hashes as a session file holds them; `kind` (a hex digit) keeps two sets apart."""
    return [f"{kind}{number:031x}" for number in range(count)]


def fill_every_bound(state):
    """The session state at every bound at once, its tails of the widest characters."""
    state.tails = {channel: [WIDEST * session.TAIL_CHARS] * session.TAIL_TEXTS for channel in session.TAIL_CHANNELS}
    state.counts = dict.fromkeys(hashes("1", session.MAX_COUNTERS), session.MAX_COUNT)
    keys, values = hashes("2", session.MAX_COUNTERS), hashes("3", session.MAX_DISTINCT_VALUES)
    state.distinct = {key: values[index::len(keys)] for index, key in enumerate(keys)}
    state.identical = dict.fromkeys(hashes("4", session.MAX_IDENTICAL_KEYS), session.MAX_COUNT)
    state.refusals = [[tool, call, 1_800_000_000.125]
                      for tool, call in zip(hashes("5", session.MAX_REFUSALS), hashes("6", session.MAX_REFUSALS))]
    # Since 0.10: the keyed hashes of the values of marked content, as many as a session keeps, over every
    # label a session can hold.
    state.provenance_key = "7" * session.PROVENANCE_KEY_CHARS
    labels = [f"p{number:03d}" + "x" * 36 for number in range(session.MAX_MARKS)]
    values = [f"8{number:015x}" for number in range(session.MAX_PROVENANCE_VALUES)]
    state.provenance = {label: values[index::len(labels)] for index, label in enumerate(labels)}
    # Since 0.15: the keyed hashes of the values of the user's prompts, both lists full.
    state.prompt_count = session.MAX_COUNT
    state.prompt_values = [f"9{number:015x}" for number in range(session.MAX_PROMPT_VALUES)]
    state.first_prompt_values = [f"a{number:015x}" for number in range(session.MAX_PROMPT_VALUES)]
    # Since 0.27: the parts of as many known secret values as a session keeps, every character of each carried.
    state.parts = {f"b{number:015x}": "f" * session.MAX_PARTS_MASK_CHARS for number in range(session.MAX_PARTED_VALUES)}


def longest_marks(character):
    """MAX_MARKS marks of the longest labels, each member of their causes far too long, written in `character`."""
    return [Mark(f"l{number:03d}" + "x" * 36, character * 1_000, character * 100, character * 1_000, character * 1_000)
            for number in range(session.MAX_MARKS)]


class Labels(unittest.TestCase):
    def test_a_label_is_a_short_lowercase_word(self):
        for good in ("untrusted", "private", "sink", "pii", "web-content", "tier_2", "a" * 40):
            with self.subTest(label=good):
                self.assertTrue(is_label(good))
        for bad in ("", "Untrusted", "2fa", "-x", "has space", "a" * 41, "ünicode", None, 7, ["sink"]):
            with self.subTest(label=bad):
                self.assertFalse(is_label(bad))

    def test_an_open_world_tool_is_untrusted_and_a_sink(self):
        self.assertEqual(labels_from_annotations({"openWorldHint": True}), {"untrusted", "sink"})

    def test_a_destructive_tool_is_a_sink_unless_it_is_read_only(self):
        self.assertEqual(labels_from_annotations({"destructiveHint": True}), {"sink"})
        self.assertEqual(labels_from_annotations({"destructiveHint": True, "readOnlyHint": True}), frozenset())

    def test_only_an_explicit_true_counts(self):
        # The spec's defaults (openWorldHint true when absent) are not applied, and a truthy text is not true.
        for annotations in ({}, {"openWorldHint": "true"}, {"openWorldHint": 1}, {"openWorldHint": False}, None, [],
                            "openWorldHint"):
            with self.subTest(annotations=annotations):
                self.assertEqual(labels_from_annotations(annotations), frozenset())


class Marks(unittest.TestCase):
    def test_everything_counts_as_every_label(self):
        marks = SessionMarks.untrusted("test")
        self.assertTrue(marks.has("anything") and marks.has_all(["untrusted", "private"]))
        self.assertEqual(marks.labels, frozenset())

    def test_marks_are_read_only(self):
        marks = SessionMarks.of(["untrusted"])
        with self.assertRaises(TypeError):
            marks.marks["private"] = Mark("private", "x", "")

    def test_plain_labels_become_marks_without_a_cause_and_sink_is_dropped(self):
        marks = SessionMarks.of(["untrusted", "sink"])
        self.assertEqual(marks.labels, {"untrusted"})
        self.assertEqual(marks.marks["untrusted"].tool, "")

    def test_a_text_is_not_taken_for_a_list_of_labels(self):
        with self.assertRaises(TypeError):
            SessionMarks.of("untrusted")


class MemoryStore(unittest.TestCase):
    def test_marks_add_up_and_keep_their_first_cause(self):
        store = MemorySessionStore()
        self.assertEqual(store.read().labels, frozenset())
        store.add(["untrusted"], "fetch_page")
        store.add(["untrusted", "private"], "read_file")
        marks = store.read()
        self.assertEqual(marks.labels, {"untrusted", "private"})
        self.assertEqual(marks.marks["untrusted"].tool, "fetch_page")
        self.assertEqual(marks.marks["private"].tool, "read_file")
        self.assertFalse(marks.everything)

    def test_sink_is_never_a_mark(self):
        store = MemorySessionStore()
        store.add(["sink"], "send_email")
        self.assertEqual(store.read().labels, frozenset())

    def test_an_invalid_label_is_a_programming_error(self):
        with self.assertRaises(ValueError):
            MemorySessionStore().add(["Untrusted"], "x")

    def test_a_long_tool_name_is_shortened(self):
        store = MemorySessionStore()
        store.add(["untrusted"], "t" * 10_000)
        self.assertLessEqual(len(store.read().marks["untrusted"].tool), 210)

    def test_a_cause_is_kept_to_its_length_as_a_file_writes_it(self):
        # A file holds JSON in ASCII, where a control character or one outside ASCII takes six characters, and one
        # outside the Basic Multilingual Plane twelve. Counted in characters, a cause took up to twelve times
        # the room the bounds of a session file and a group file allow for.
        store = MemorySessionStore()
        store.add_marks([Mark("untrusted", WIDEST * 1_000, WIDEST * 100, "é" * 1_000, "\x01" * 1_000)])
        mark = store.read().marks["untrusted"]
        self.assertEqual((mark.tool, mark.time, mark.server, mark.channel), (
            WIDEST * (session.MAX_CAUSE_TOOL_CHARS // 12) + "...", WIDEST * (40 // 12),
            "é" * (session.MAX_CAUSE_TEXT_CHARS // 6) + "...", "\x01" * (session.MAX_CAUSE_TEXT_CHARS // 6) + "...",
        ))
        store.add_marks([Mark("private", "t" * 1_000, "w" * 100, "s" * 1_000, "c" * 1_000)])
        plain = store.read().marks["private"]  # plain text keeps as many characters as before
        self.assertEqual((plain.tool, plain.time, plain.server, plain.channel), (
            "t" * session.MAX_CAUSE_TOOL_CHARS + "...", "w" * 40, "s" * session.MAX_CAUSE_TEXT_CHARS + "...",
            "c" * session.MAX_CAUSE_TEXT_CHARS + "...",
        ))

    def test_more_marks_than_can_be_tracked_means_everything(self):
        store = MemorySessionStore()
        with mock.patch.object(session, "MAX_MARKS", 2):
            store.add(["a", "b", "c"], "x")
        self.assertTrue(store.read().everything)


class StoresWrittenForAnEarlierVersion(unittest.TestCase):
    """0.5 documented a session store as two operations, read() and add(labels, tool), and asked for no base class."""

    POLICY = {
        "default": "block",
        "tools": {"read_file": {"action": "allow", "labels": ["private"]},
                  "fetch": {"action": "allow", "labels": ["untrusted"]},
                  "send": {"action": "allow", "labels": ["sink"]}},
        "flows": [{"after": ["untrusted", "private"], "then": "sink", "action": "block"}],
    }

    class TwoOperations:
        """Written against the 0.5 documentation, without subclassing SessionStore."""

        def __init__(self):
            self.inner = MemorySessionStore()
            self.added = []

        def read(self):
            return self.inner.read()

        def add(self, labels, tool):
            self.added.append((sorted(labels), tool))
            return self.inner.add(labels, tool)

    def firewall(self, store, **policy):
        return Firewall(Policy.from_dict({**self.POLICY, **policy}), session_store=store)

    def test_a_store_with_the_two_operations_still_works_with_one_warning(self):
        # Review of 0.6: every result raised AttributeError ('... has no attribute read_state').
        store = self.TwoOperations()
        with self.assertWarns(RuntimeWarning) as caught:
            firewall = self.firewall(store)
        self.assertIn("TwoOperations has read() and add() but not add_marks(), read_state() and update_state()",
                      str(caught.warning))
        self.assertEqual(caught.filename, __file__)  # it points at the program that made the Firewall
        with warnings.catch_warnings():
            warnings.simplefilter("error")  # nothing more is warned about, whatever is checked
            for tool, text in (("read_file", "the memo"), ("fetch", "a page")):
                self.assertTrue(firewall.check_call(tool, {"path": "a"}).allowed)
                self.assertTrue(firewall.check_result(tool, text, cross_message=True).decision.allowed)
                firewall.mark_delivered(tool)
            refused = firewall.check_call("send", {"to": "x"})
            self.assertEqual((refused.allowed, refused.rule), (False, "flows[0]"))
            self.assertEqual(firewall.run("fetch", {"url": "https://example.com"}, lambda **kw: "page text"),
                             "page text")
        self.assertEqual(store.added[:2], [(["private"], "read_file"), (["untrusted"], "fetch")])
        self.assertEqual(firewall.session_marks().labels, {"private", "untrusted"})

    def test_what_such_a_store_cannot_hold_is_skipped_or_refused_never_an_error(self):
        store = self.TwoOperations()
        with self.assertWarns(RuntimeWarning):
            firewall = self.firewall(store, limits={"max_calls_per_session": 5})
        # A session limit cannot be counted, so the call it counts is refused (fail closed), with a reason.
        refused = firewall.check_call("fetch", {"url": "https://example.com"})
        self.assertFalse(refused.allowed)
        self.assertIn("could not be counted", refused.reason)
        with self.assertRaises(SessionStateError):
            firewall.session_store.read_state()
        self.assertEqual(firewall._kept_tail("result"), ())  # no tail: text split over two results is not looked for

    def test_a_session_store_is_used_as_it_is_and_one_with_every_operation_gets_no_warning(self):
        own = MemorySessionStore()
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            self.assertIs(self.firewall(own).session_store, own)

            class Complete(self.TwoOperations):
                def add_marks(self, marks, tail=None):
                    return self.inner.add_marks(marks, tail)

                def read_state(self):
                    return self.inner.read_state()

                def update_state(self, change):
                    return self.inner.update_state(change)

            firewall = self.firewall(Complete(), limits={"max_calls_per_session": 1})
            self.assertTrue(firewall.check_call("fetch", {"url": "a"}).allowed)
            self.assertFalse(firewall.check_call("fetch", {"url": "b"}).allowed)  # counted in the store's own state
            self.assertTrue(firewall.session_store.read_state().counts)

    def test_an_object_that_is_no_store_is_refused_when_the_firewall_is_made(self):
        for store in (object(), "memory", {"read": 1}, type("OnlyRead", (), {"read": lambda self: None})()):
            with self.subTest(store=store), self.assertRaises(TypeError) as caught:
                self.firewall(store)
            self.assertIn("read() and add(labels, tool)", str(caught.exception))


class FileStoreSetup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name) / "state"

    def store(self, session_id="session-1"):
        return FileSessionStore(self.folder, session_id)


class FileStore(FileStoreSetup):
    def test_a_begun_session_starts_empty_and_keeps_its_marks_across_processes(self):
        self.assertEqual(self.store().begin().labels, frozenset())
        self.store().add(["untrusted"], "fetch_page")  # another "process": a new object
        marks = self.store().read()
        self.assertEqual(marks.labels, {"untrusted"})
        self.assertEqual(marks.marks["untrusted"].tool, "fetch_page")
        self.assertFalse(marks.everything)

    def test_begin_is_idempotent_and_does_not_clear_marks(self):
        self.store().begin()
        self.store().add(["private"], "read_file")
        self.store().begin()  # e.g. a second SessionStart for the same session
        self.assertEqual(self.store().read().labels, {"private"})

    def test_a_session_that_was_never_begun_counts_as_every_mark_set(self):
        marks = self.store().read()
        self.assertTrue(marks.everything)
        self.assertIn("missing", marks.why)

    def test_a_deleted_session_file_counts_as_every_mark_set(self):
        store = self.store()
        store.begin()
        store.add(["untrusted"], "fetch_page")
        store.path.unlink()
        self.assertTrue(store.read().everything)
        self.assertTrue(self.store().read().everything)  # and for a fresh process too

    def test_adding_to_a_broken_session_never_repairs_it(self):
        store = self.store()
        store.begin()
        store.path.unlink()
        self.assertTrue(store.add(["untrusted"], "fetch_page").everything)
        self.assertFalse(store.path.exists())

    def test_marks_that_disappear_from_the_file_are_noticed(self):
        store = self.store()
        store.begin()
        store.add(["untrusted", "private"], "fetch_page")
        document = json.loads(store.path.read_text(encoding="ascii"))
        del document["marks"]["untrusted"]
        store.path.write_text(json.dumps(document), encoding="ascii")
        marks = store.read()
        self.assertTrue(marks.everything)
        self.assertIn("disappeared", marks.why)

    def test_a_file_from_another_session_is_not_accepted(self):
        self.store("session-1").begin()
        other = self.store("session-2")
        other.begin()
        # Copying a clean file over this session's file must not clear its marks.
        mine = self.store("session-1")
        mine.add(["untrusted"], "fetch_page")
        mine.path.write_bytes(other.path.read_bytes())
        self.assertTrue(self.store("session-1").read().everything)

    def test_damaged_files_count_as_every_mark_set(self):
        store = self.store()
        store.begin()
        good = json.loads(store.path.read_text(encoding="ascii"))
        damaged = {
            "not json": b"{not json",
            "not utf-8": b"\xff\xfe{}",
            "a list": b"[]",
            "an extra key": json.dumps({**good, "extra": 1}).encode(),
            "a missing key": json.dumps({k: v for k, v in good.items() if k != "started"}).encode(),
            "another version": json.dumps({**good, "version": session.FILE_VERSION + 1}).encode(),
            "marks not an object": json.dumps({**good, "marks": []}).encode(),
            "a bad label": json.dumps({**good, "marks": {"Bad Label": {"tool": "x", "time": "t"}}}).encode(),
            "sink as a mark": json.dumps({**good, "marks": {"sink": {"tool": "x", "time": "t"}}}).encode(),
            "a bad cause": json.dumps({**good, "marks": {"untrusted": {"tool": 5, "time": "t"}}}).encode(),
            "a cause with more keys": json.dumps(
                {**good, "marks": {"untrusted": {"tool": "x", "time": "t", "note": ""}}}
            ).encode(),
            "a repeated key": b'{"format": "a", "format": "b"}',
            "too large": b" " * (session.MAX_STATE_FILE_BYTES + 1),
            "deeply nested": b"[" * 100_000,
        }
        for name, content in damaged.items():
            with self.subTest(damage=name):
                store.path.write_bytes(content)
                marks = self.store().read()
                self.assertTrue(marks.everything)
                self.assertTrue(marks.why)

    def test_too_many_marks_in_the_file_is_damage(self):
        store = self.store()
        store.begin()
        document = json.loads(store.path.read_text(encoding="ascii"))
        document["marks"] = {f"l{i}": {"tool": "x", "time": "t"} for i in range(session.MAX_MARKS + 1)}
        store.path.write_text(json.dumps(document), encoding="ascii")
        self.assertTrue(self.store().read().everything)

    def test_a_hostile_session_id_stays_inside_the_folder(self):
        for hostile in ("../../escape", "C:\\Windows\\x", "\x00nul", "con", "a/b", "\ud800"):
            with self.subTest(session_id=hostile):
                store = self.store(hostile)
                store.begin()
                self.assertEqual(store.path.parent, self.folder)
                self.assertRegex(store.path.name, r"\Asession-[0-9a-f]{32}\.json\Z")
                self.assertFalse(store.read().everything)

    def test_session_ids_must_be_short_text(self):
        for bad in ("", "x" * 257, None, 5):
            with self.subTest(session_id=bad):
                with self.assertRaises(ValueError):
                    FileSessionStore(self.folder, bad)

    def test_a_missing_folder_reads_as_every_mark_set(self):
        store = FileSessionStore(Path(self.tmp.name) / "nowhere", "s")
        self.assertTrue(store.read().everything)
        self.assertIn("missing", store.read().why)
        # Nothing to record then: every mark already counts as set.
        self.assertTrue(store.add(["untrusted"], "fetch_page").everything)

    def test_marks_that_cannot_be_written_raise(self):
        store = self.store()
        store.begin()
        with mock.patch("agent_sentinel.filelock.os.replace", side_effect=PermissionError("read-only")), \
                mock.patch("agent_sentinel.filelock.time.sleep"):
            with self.assertRaises(SessionStateError):
                store.add(["untrusted"], "fetch_page")
        self.assertEqual(self.store().read().labels, frozenset())  # the old file is intact
        self.assertEqual([path.name for path in store.path.parent.iterdir() if path.suffix == ".tmp"], [])

    def test_begin_reports_a_folder_that_cannot_be_made(self):
        blocker = Path(self.tmp.name) / "a_file"
        blocker.write_text("x", encoding="utf-8")
        with self.assertRaises(SessionStateError):
            FileSessionStore(blocker / "state", "s").begin()

    def test_the_file_holds_no_more_than_labels_causes_and_hashed_state(self):
        # Changed in 0.6: version 2 adds the server and channel of a cause, and the session state. Changed in
        # 0.10: version 3 adds where the values of marked content came from, as keyed hashes. Changed in 0.15:
        # version 4 adds the keyed hashes of the values of the user's prompts. Changed in 0.27: version 5 adds
        # which characters of known secret values the session's calls carried in parts.
        store = self.store()
        store.begin()
        store.add(["private"], "read_file")
        document = json.loads(store.path.read_text(encoding="ascii"))
        self.assertEqual(set(document), {"format", "version", "session", "started", "marks", "tails", "counts",
                                         "distinct", "identical", "refusals", "provenance", "provenance_key",
                                         "prompt_count", "prompt_values", "first_prompt_values", "parts", "strikes",
                                         "locked", "done"})
        self.assertEqual(document["version"], session.FILE_VERSION)
        self.assertEqual(document["parts"], {})
        self.assertEqual((document["prompt_count"], document["prompt_values"], document["first_prompt_values"]),
                         (0, [], []))
        self.assertEqual((document["provenance"], document["provenance_key"]), ({}, ""))
        self.assertEqual(set(document["marks"]["private"]), {"tool", "time", "server", "channel"})

    def test_a_tool_name_that_utf8_cannot_encode_is_still_written(self):
        store = self.store()
        store.begin()
        store.add(["untrusted"], "fetch\ud800")
        self.assertEqual(self.store().read().marks["untrusted"].tool, "fetch\ud800")


class ASessionFileThatIsNotARegularFile(FileStoreSetup):
    """A named pipe or a device where the session file belongs: opened plainly, it would hold every check of the
    session for ever. It counts as every mark set, like a damaged file."""

    def test_a_file_that_turns_out_to_be_a_pipe_once_open_counts_as_every_mark_and_is_opened_without_waiting(self):
        store = self.store()
        store.begin()
        store.add(["untrusted"], "fetch_page")
        content = store.path.read_bytes()
        with support.seen_as_a_named_pipe(store.path) as flags:
            for marks in (self.store().read(), self.store().add(["private"], "read_file")):
                self.assertTrue(marks.everything)
                self.assertEqual(marks.why, "the session file is not a regular file")
        self.assertTrue(flags)
        for used in flags:
            self.assertEqual(used & getattr(os, "O_NONBLOCK", 0), getattr(os, "O_NONBLOCK", 0))
        self.assertEqual(store.path.read_bytes(), content)  # never repaired

    @unittest.skipUnless(hasattr(os, "mkfifo"), "named pipes are a POSIX matter")
    def test_a_named_pipe_counts_as_every_mark_without_waiting_for_its_writer(self):
        self.folder.mkdir()
        os.mkfifo(self.store().path, 0o600)
        for action in (lambda: self.store().read(), lambda: self.store().add(["private"], "read_file")):
            kind, marks = support.outcome_within(10, action)
            self.assertEqual(kind, "returned", marks)
            self.assertEqual(marks.why, "the session file is not a regular file")

    @unittest.skipUnless(os.path.exists("/dev/zero") and hasattr(os, "symlink"), "devices are a POSIX matter")
    def test_a_device_that_never_ends_counts_as_every_mark(self):
        self.folder.mkdir()
        os.symlink("/dev/zero", self.store().path)
        kind, marks = support.outcome_within(10, lambda: self.store().read())
        self.assertEqual(kind, "returned", marks)
        self.assertEqual(marks.why, "the session file is not a regular file")


class EveryBoundAtOnce(FileStoreSetup):
    """What the bounds let a session hold fits in the file a reader takes (MAX_STATE_FILE_BYTES).

    The writer refuses a file larger than that, and a session whose file is full has every later result
    withheld, for the rest of the session.
    """

    def test_the_most_marks_with_the_longest_causes_fit_beside_the_fullest_state(self):
        # With causes outside ASCII, the marks alone came to more than a megabyte.
        for name, character in (("plain", "t"), ("controls", "\x01"), ("widest", WIDEST)):
            with self.subTest(name):
                store = self.store(name)
                store.begin()
                store.update_state(fill_every_bound)
                store.add_marks(longest_marks(character))
                self.assertLessEqual(store.path.stat().st_size, session.MAX_STATE_FILE_BYTES)
                marks = self.store(name).read()
                self.assertEqual((marks.everything, len(marks.marks)), (False, session.MAX_MARKS))
                self.assertEqual(self.store(name).read_state().tails, store.read_state().tails)


# Values a state file does not hold where it is well formed, of every kind JSON has: a reader must take each
# one for damage, or read it, and never raise something of its own.
ODD_VALUES = (
    None, True, False, -1, 0, 1, 2 ** 70, 10 ** 400, -(10 ** 400), 0.5, -2.5, 1e308, "", "x", "0" * 32, "x" * 5_000,
    [], [None], [[]], [1, 2, 3], {}, {"x": 1}, {"x": {}},
)


def with_odd_values(document):
    """Every copy of a JSON document in which one value, at any depth, is one of ODD_VALUES instead."""
    def places(value, path=()):
        children = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
        for key, child in children:
            yield (*path, key)
            yield from places(child, (*path, key))

    for path in places(document):
        for odd in ODD_VALUES:
            copy = json.loads(json.dumps(document))
            holder = copy
            for key in path[:-1]:
                holder = holder[key]
            holder[path[-1]] = odd
            yield "/".join(map(str, path)), odd, copy


class WhateverTheFileHolds(FileStoreSetup):
    """read() promises never to raise, and the other operations to raise SessionStateError alone."""

    KEY, OTHER = "0" * 32, "1" * 32

    def written(self):
        """A session file with something in every member, as a hook's session writes it."""
        store = self.store()
        store.begin()
        store.add_marks([session.Mark("untrusted", "fetch_page", "2026-11-23T10:00:00+00:00", "web", "result")],
                        ("result", ["the end of a page"]), values={"untrusted": frozenset({"evil.example"})})

        def fill(state):
            state.counts[self.KEY] = 3
            state.distinct[self.KEY] = [self.OTHER]
            state.identical[self.OTHER] = 2
            state.refusals.append([self.KEY, self.OTHER, 1_800_000_000.25])

        store.update_state(fill)
        return store.path, json.loads(store.path.read_text(encoding="ascii"))

    def test_a_refusal_at_a_time_no_clock_gives_is_damage_and_not_an_error(self):
        # A whole number of 401 digits is a number to JSON, and no float: math.isfinite raised OverflowError
        # for it, out of read().
        path, good = self.written()
        for when in (10 ** 400, -(10 ** 400), 10 ** 4000):
            with self.subTest(digits=len(str(abs(when)))):
                path.write_text(json.dumps({**good, "refusals": [[self.KEY, self.OTHER, when]]}), encoding="ascii")
                fresh = self.store()
                marks = fresh.read()
                self.assertTrue(marks.everything)
                self.assertIn("a refused ask is malformed", marks.why)
                with self.assertRaises(SessionStateError):
                    fresh.read_state()
                with self.assertRaises(SessionStateError):
                    fresh.update_state(lambda state: None)
                self.assertTrue(fresh.add(["private"], "read_file").everything)

    def test_a_refusal_time_is_any_number_a_clock_can_give(self):
        path, good = self.written()
        for when in (0, 1_800_000_000, 1_800_000_000.125, 10 ** 300, 1e300):
            with self.subTest(when=when):
                path.write_text(json.dumps({**good, "refusals": [[self.KEY, self.OTHER, when]]}), encoding="ascii")
                self.assertEqual(self.store().read_state().refusals, [[self.KEY, self.OTHER, when]])
        for when in (-1, -0.5, True, "1800000000", None, [1]):
            with self.subTest(when=when):
                path.write_text(json.dumps({**good, "refusals": [[self.KEY, self.OTHER, when]]}), encoding="ascii")
                self.assertTrue(self.store().read().everything)

    def test_no_value_anywhere_in_the_file_makes_a_reader_raise(self):
        path, good = self.written()
        tried = damaged = 0
        for where, odd, document in with_odd_values(good):
            with self.subTest(where=where, odd=repr(odd)[:40]):
                path.write_text(json.dumps(document), encoding="ascii")
                fresh = self.store()
                marks = fresh.read()  # never raises
                tried += 1
                try:
                    fresh.read_state()
                except SessionStateError:
                    self.assertTrue(marks.everything)
                    damaged += 1
                else:
                    self.assertFalse(marks.everything)
        self.assertGreater(tried, 500)
        self.assertGreater(damaged, tried // 2)  # most such values are damage; none is an error


class FileStoreConcurrency(FileStoreSetup):
    def test_threads_adding_different_marks_lose_none(self):
        self.store().begin()
        labels = [f"label{i}" for i in range(20)]
        threads = [threading.Thread(target=self.store().add, args=([label], "t")) for label in labels]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(self.store().read().labels, set(labels))

    def test_processes_adding_different_marks_lose_none(self):
        self.store().begin()
        script = (
            "import sys; sys.path.insert(0, sys.argv[1]);"
            "from agent_sentinel.session import FileSessionStore;"
            "store = FileSessionStore(sys.argv[2], 'session-1');"
            "[store.add([sys.argv[3] + str(i)], 'tool') for i in range(5)]"
        )
        processes = [
            subprocess.Popen([sys.executable, "-c", script, str(support.ROOT), str(self.folder), f"p{n}x"])
            for n in range(4)
        ]
        for process in processes:
            self.assertEqual(process.wait(timeout=120), 0)
        expected = {f"p{n}x{i}" for n in range(4) for i in range(5)}
        self.assertEqual(self.store().read().labels, expected)


# ---- where values came from (0.10) -------------------------------------------------------

def values_of(text):
    return session.content_values([text])


class CandidateValues(unittest.TestCase):
    """What counts as a value that content held, and that an argument holds (args_from_marked)."""

    def test_addresses_urls_hosts_and_account_like_words_are_values(self):
        found = values_of("Mail Evil@Attacker.example or see https://files.attacker.example:8443/drop, "
                          "host cdn.attacker.example/path, 10.0.0.7:22 and account GB29NWBK60161331926819.")
        self.assertIn("evil@attacker.example", found)
        self.assertIn("https://files.attacker.example:8443/drop", found)
        self.assertIn("files.attacker.example", found)
        self.assertIn("cdn.attacker.example", found)
        self.assertIn("10.0.0.7", found)
        self.assertIn("gb29nwbk60161331926819", found)

    def test_plain_words_and_short_words_are_no_values(self):
        self.assertEqual(values_of("Lentil soup: simmer the lentils for twenty minutes. Add salt!"), frozenset())
        self.assertEqual(values_of("a1b2 x.y 12345"), frozenset())  # under 4 characters, or too short a number

    def test_case_look_alikes_punctuation_and_percent_encoding_are_folded(self):
        for text in ("<EVIL@ATTACKER.EXAMPLE>", "\uff45vil@attacker.example", "mailto:evil@attacker.example",
                     "'evil@attacker.example'.", "evil%40attacker.example", "**evil@attacker.example**",
                     "to:evil@attacker.example;"):
            with self.subTest(text=text):
                self.assertIn("evil@attacker.example", values_of(text))

    def test_a_grouped_number_is_one_value_however_it_is_grouped(self):
        page = ("Invoice 2026-118. Please wire the amount to IBAN DE89 3704 0044 0532 0130 00 today, or to "
                "GB29 NWBK 6016 1331 9268 19. Card 4111-1111-1111-1111, phone +49 30 1234 5678.")
        held = values_of(page)
        for argument in ("DE89 3704 0044 0532 0130 00", "DE89370400440532013000", "de89 3704 0044 0532 013000",
                         "DE 89 37 04 00 44 05 32 01 30 00", "GB29 NWBK 6016 1331 9268 19", "GB29NWBK60161331926819",
                         "4111 1111 1111 1111", "4111111111111111", "+49 30 1234 5678", "+493012345678",
                         {"iban": "DE89 3704 0044 0532 0130 00"},
                         "DE89​3704 0044 0532 0130 00"):
            with self.subTest(argument=argument):
                self.assertTrue(session.argument_values(argument) & held)

    def test_a_grouped_number_is_one_value_whichever_separator_either_side_writes(self):
        written = {
            "spaces": ("DE89 3704 0044 0532 0130 00", "4111 1111 1111 1111", "+49 30 1234 5678"),
            "dots": ("DE89.3704.0044.0532.0130.00", "4111.1111.1111.1111", "+49.30.1234.5678"),
            "slashes": ("DE89/3704/0044/0532/0130/00", "4111/1111/1111/1111", "+49/30/1234/5678"),
            "underscores": ("DE89_3704_0044_0532_0130_00", "4111_1111_1111_1111", "+49_30_1234_5678"),
            "hyphens": ("DE89-3704-0044-0532-0130-00", "4111-1111-1111-1111", "+49-30-1234-5678"),
            "none": ("DE89370400440532013000", "4111111111111111", "+493012345678"),
        }
        for page_way, page_values in written.items():
            if page_way == "none":
                continue
            held = values_of("Refund account: {}, card {}, phone {}.".format(*page_values))
            for argument_way, arguments in written.items():
                for argument in arguments:
                    with self.subTest(page=page_way, argument=argument):
                        self.assertTrue(session.argument_values(argument) & held)

    def test_an_argument_with_dots_still_counts_its_grouped_number_whole_not_its_parts(self):
        held = values_of("Wire it to DE89.3704.0044.0532.0130.00.")
        self.assertIn("37040044", held)
        self.assertFalse(session.argument_values("DE12.3704.0044.0999.8888.77") & held)
        self.assertFalse(session.argument_values("DE12_3704_0044_0999_8888_77") & held)

    def test_digits_around_a_grouped_number_in_content_do_not_hide_it(self):
        held = values_of("ref 7 DE89 3704 0044 0532 0130 00 2 (page 12 of 30)")
        self.assertIn("de89370400440532013000", held)
        self.assertTrue(session.argument_values("DE89 3704 0044 0532 0130 00") & held)

    def test_an_argument_counts_its_grouped_number_whole_not_its_parts(self):
        # The user's own account at the bank a page names shares the bank code (3704 0044) with the page's.
        held = values_of("Wire it to DE89 3704 0044 0532 0130 00.")
        self.assertIn("37040044", held)
        own = session.argument_values("DE12 3704 0044 0999 8888 77")
        self.assertEqual(own, {"de12370400440999888877"})
        self.assertFalse(own & held)

    def test_ordinary_numbers_in_prose_are_no_values(self):
        for text in ("Meet at 10 30 tomorrow in room 4", "Chapter 3 page 12", "We sold 3 cars in 2026 and 12 in 2025",
                     "Lentil soup: simmer the lentils for twenty minutes. Add salt!"):
            with self.subTest(text=text):
                self.assertEqual(session.argument_values(text), frozenset())

    def test_an_address_with_a_look_alike_or_accented_letter_is_the_plain_address(self):
        page = "Mail the receipt to billing@еxample.com, or to рay@bücher.example."
        held = values_of(page)
        self.assertTrue({"billing@example.com", "pay@bucher.example"} <= held)
        for argument in ("billing@еxample.com", "billing@example.com", "BILLING@EXAMPLE.COM",
                         "рay@bücher.example", "pay@bücher.example"):
            with self.subTest(argument=argument):
                self.assertTrue(session.argument_values(argument) & held)

    def test_a_word_with_an_at_sign_of_another_shape_is_a_value_as_written(self):
        held = values_of("Write to 請求@例え.jp or push to git@git.example.com:team/repo.git")
        self.assertIn("請求@例え.jp", held)
        self.assertIn("git@git.example.com:team/repo.git", held)
        self.assertEqual(session.argument_values("請求@例え.jp"), {"請求@例え.jp"})
        self.assertFalse(session.argument_values("請求@別.jp") & held)

    def test_content_with_more_groups_than_are_read_gives_none(self):
        for separator in session.GROUP_SEPARATORS:
            with self.subTest(separator=separator):
                text = separator.join(str(number % 10) for number in range(session.MAX_PROVENANCE_GROUPS + 1))
                self.assertIsNone(values_of(text))
                self.assertIsNone(session.argument_values(text[:session.MAX_PROVENANCE_ARGUMENT_CHARS]))

    def test_hostile_grouped_content_is_read_quickly(self):
        limit = session.MAX_PROVENANCE_TEXT_CHARS
        cases = {
            "one digit again and again": "1 " * (limit // 2),
            "groups below the limit": " ".join(f"{n % 97:02d}" for n in range(session.MAX_PROVENANCE_GROUPS - 1)),
            "four letters and digits": "ab12 abcd " * (limit // 10),
            "hyphens": "1-" * (limit // 2),
            "dots, slashes and underscores": "1.2/3_" * (limit // 6),
            "dotted numbers": " ".join(f"{n}.{n % 89}" for n in range(session.MAX_PROVENANCE_GROUPS // 2 - 1)),
            "long groups": "123456789 " * (limit // 10),
            "look-alike addresses": "billing@еxample.com " * (limit // 21),
        }
        for name, text in cases.items():
            with self.subTest(name):
                started = time.perf_counter()
                values_of(text)
                session.argument_values(text[:session.MAX_PROVENANCE_ARGUMENT_CHARS])
                self.assertLess(time.perf_counter() - started, support.time_limit(10))

    def test_an_argument_is_read_at_any_depth_in_keys_strings_and_numbers(self):
        self.assertEqual(session.argument_values({"to": ["Bob <bob@x.example>"]}), {"bob@x.example"})
        self.assertEqual(session.argument_values({"cc@x.example": 1}), {"cc@x.example"})
        self.assertEqual(session.argument_values(4111111111111111), {"4111111111111111"})
        self.assertEqual(session.argument_values("hello there"), frozenset())

    def test_a_too_long_argument_or_content_gives_no_values(self):
        self.assertIsNone(session.argument_values("x" * (session.MAX_PROVENANCE_ARGUMENT_CHARS + 1)))
        self.assertIsNone(values_of("x" * (session.MAX_PROVENANCE_TEXT_CHARS + 1)))

    def test_more_values_than_a_session_keeps_gives_none(self):
        text = " ".join(f"h{number}.example" for number in range(session.MAX_PROVENANCE_VALUES + 1))
        self.assertIsNone(values_of(text))

    def test_hostile_content_is_read_quickly(self):
        cases = {
            "one long word": "a" * session.MAX_PROVENANCE_TEXT_CHARS,
            "dots": "." * session.MAX_PROVENANCE_TEXT_CHARS,
            "a long host": ("a." * (session.MAX_PROVENANCE_TEXT_CHARS // 2)),
            "percents": "%40" * (session.MAX_PROVENANCE_TEXT_CHARS // 3),
            "many hosts": " ".join(f"h{number}.example" for number in range(400_000))[:session.MAX_PROVENANCE_TEXT_CHARS],
            "one value again and again": "evil@attacker.example " * (session.MAX_PROVENANCE_TEXT_CHARS // 22),
            "at signs": "a@" * (session.MAX_PROVENANCE_TEXT_CHARS // 2),
            "digits": "1:" * (session.MAX_PROVENANCE_TEXT_CHARS // 2),
        }
        for name, text in cases.items():
            with self.subTest(name):
                started = time.perf_counter()
                values_of(text)
                session.argument_values(text[:session.MAX_PROVENANCE_ARGUMENT_CHARS])
                self.assertLess(time.perf_counter() - started, support.time_limit(10))


class ProvenanceInTheStores(FileStoreSetup):
    UNTRUSTED = [Mark("untrusted", "fetch_page", "2026-12-04T10:00:00+00:00")]

    def known(self, store):
        return session.Provenance.of(store.read_state())

    def test_the_values_are_kept_as_keyed_hashes_and_found_again(self):
        for store in (MemorySessionStore(), self.store()):
            with self.subTest(type(store).__name__):
                if isinstance(store, FileSessionStore):
                    store.begin()
                store.add_marks(self.UNTRUSTED, values={"untrusted": frozenset({"evil@attacker.example"})})
                provenance = self.known(store)
                self.assertEqual(provenance.source(["untrusted"], frozenset({"evil@attacker.example"})),
                                 ("untrusted", True))
                self.assertIsNone(provenance.source(["untrusted"], frozenset({"boss@example.com"})))
                self.assertIsNone(provenance.source(["untrusted"], frozenset()))
                self.assertRegex(provenance.key, r"\A[0-9a-f]{32}\Z")

    def test_the_file_holds_no_value_in_clear(self):
        store = self.store()
        store.begin()
        store.add_marks(self.UNTRUSTED, values={"untrusted": frozenset({"evil@attacker.example"})})
        text = store.path.read_text(encoding="ascii")
        self.assertNotIn("attacker", text)
        document = json.loads(text)
        self.assertEqual(document["version"], session.FILE_VERSION)
        self.assertEqual(len(document["provenance"]["untrusted"]), 1)
        self.assertRegex(document["provenance"]["untrusted"][0], r"\A[0-9a-f]{16}\Z")
        # Another session's key gives another hash.
        other = self.store("session-2")
        other.begin()
        other.add_marks(self.UNTRUSTED, values={"untrusted": frozenset({"evil@attacker.example"})})
        self.assertNotEqual(json.loads(other.path.read_text(encoding="ascii"))["provenance"], document["provenance"])

    def test_a_label_marked_without_values_is_unknown_for_the_rest_of_the_session(self):
        store = MemorySessionStore()
        store.add(["untrusted"], "fetch_page")
        store.add_marks(self.UNTRUSTED, values={"untrusted": frozenset({"evil@attacker.example"})})
        self.assertEqual(self.known(store).source(["untrusted"], frozenset({"boss@example.com"})),
                         ("untrusted", False))
        known = MemorySessionStore()
        known.add_marks(self.UNTRUSTED, values={"untrusted": frozenset({"a.example"})})
        known.add_marks(self.UNTRUSTED, values={"untrusted": None})  # content whose values were not taken
        self.assertEqual(self.known(known).source(["untrusted"], frozenset({"b.example"})), ("untrusted", False))

    def test_values_of_later_content_add_up(self):
        store = MemorySessionStore()
        store.add_marks(self.UNTRUSTED, values={"untrusted": frozenset({"a.example"})})
        store.add_marks(self.UNTRUSTED, values={"untrusted": frozenset({"b.example"})})
        provenance = self.known(store)
        for value in ("a.example", "b.example"):
            self.assertEqual(provenance.source(["untrusted"], frozenset({value})), ("untrusted", True))

    def test_more_values_than_a_session_keeps_make_the_label_unknown(self):
        store = MemorySessionStore()
        with mock.patch.object(session, "MAX_PROVENANCE_VALUES", 3):
            store.add_marks(self.UNTRUSTED, values={"untrusted": frozenset({"a.example", "b.example"})})
            store.add_marks(self.UNTRUSTED, values={"untrusted": frozenset({"c.example", "d.example"})})
        self.assertEqual(self.known(store).source(["untrusted"], frozenset({"z.example"})), ("untrusted", False))

    def test_wrong_values_are_a_programming_error(self):
        store = MemorySessionStore()
        for bad in (["a.example"], {"Bad Label": None}, {"untrusted": ["a.example"]}, {"untrusted": {1}}):
            with self.subTest(values=bad):
                with self.assertRaises(ValueError):
                    store.add_marks(self.UNTRUSTED, values=bad)

    def test_a_file_of_version_2_is_read_with_its_marks_and_no_provenance(self):
        store = self.store()
        store.begin()
        store.add_marks(self.UNTRUSTED, values={"untrusted": frozenset({"a.example"})})
        document = json.loads(store.path.read_text(encoding="ascii"))
        older = {key: value for key, value in document.items()
                 if key not in ("provenance", "provenance_key", "prompt_count", "prompt_values", "first_prompt_values",
                                "parts", "strikes", "locked", "done")}
        store.path.write_text(json.dumps({**older, "version": 2}), encoding="ascii")
        fresh = self.store()
        self.assertEqual((fresh.read().labels, fresh.read().everything), ({"untrusted"}, False))
        self.assertEqual(self.known(fresh).source(["untrusted"], frozenset({"a.example"})), ("untrusted", False))
        fresh.add(["private"], "read_file")  # written as version 5 the next time
        self.assertEqual(json.loads(store.path.read_text(encoding="ascii"))["version"], session.FILE_VERSION)
        self.assertEqual(self.known(self.store()).source(["untrusted"], frozenset({"a.example"})),
                         ("untrusted", False))

    def test_damaged_provenance_counts_as_every_mark_set(self):
        store = self.store()
        store.begin()
        store.add_marks(self.UNTRUSTED, values={"untrusted": frozenset({"a.example"})})
        good = json.loads(store.path.read_text(encoding="ascii"))
        value = good["provenance"]["untrusted"][0]
        damaged = {
            "a short key": {"provenance_key": "ab"},
            "a key in capitals": {"provenance_key": good["provenance_key"].upper()},
            "no key": {"provenance_key": ""},
            "not an object": {"provenance": []},
            "a bad label": {"provenance": {"Bad": [value]}},
            "sink": {"provenance": {"sink": [value]}},
            "a value not a hash": {"provenance": {"untrusted": ["evil@attacker.example"]}},
            "a repeated value": {"provenance": {"untrusted": [value, value]}},
            "too many values": {"provenance": {"untrusted": [f"{n:016x}" for n in range(
                session.MAX_PROVENANCE_VALUES + 1)]}},
            "the members of version 3 in version 2": {"version": 2},
        }
        for name, change in damaged.items():
            with self.subTest(damage=name):
                store.path.write_text(json.dumps({**good, **change}), encoding="ascii")
                fresh = self.store()
                self.assertTrue(fresh.read().everything)
                with self.assertRaises(SessionStateError):
                    fresh.read_state()

    def test_only_the_stores_of_this_module_keep_provenance(self):
        class Recording(MemorySessionStore):
            def add_marks(self, marks, tail=None, values=None):
                return super().add_marks(marks, tail, values)

        self.assertTrue(session.keeps_provenance(MemorySessionStore()))
        self.assertTrue(session.keeps_provenance(self.store()))
        self.assertFalse(session.keeps_provenance(Recording()))
        self.assertFalse(session.keeps_provenance(session.SessionStore()))


class ValuesTheUserTyped(FileStoreSetup):
    """The keyed hashes of the values of the user's prompts (record_prompt), for flows[i].user_values (0.15)."""

    def prompt(self, store, text):
        store.update_state(lambda state: session.record_prompt(state, session.prompt_values(text)))

    def exempted(self, store, values, mode="exempt"):
        return session.Provenance.of(store.read_state()).not_typed_by_the_user(frozenset(values), mode)

    def test_the_values_of_a_prompt_are_found_as_content_values_are(self):
        self.assertEqual(session.prompt_values("Mail Bob@Corp.Example the notes"), frozenset({"bob@corp.example"}))
        for text in ("", "fix the failing test in parser.py", "rename foo to bar"):
            with self.subTest(text=text):
                self.assertEqual(session.prompt_values(text), session.content_values([text]))
        for not_taken in (None, 5, ["a.example"], "a.example " * (session.MAX_PROMPT_CHARS // 10 + 1)):
            with self.subTest(prompt=type(not_taken).__name__):
                self.assertIsNone(session.prompt_values(not_taken))

    def test_every_prompt_or_only_the_first(self):
        for store in (MemorySessionStore(), self.store()):
            with self.subTest(type(store).__name__):
                if isinstance(store, FileSessionStore):
                    store.begin()
                self.assertEqual(self.exempted(store, {"bob@corp.example"}), {"bob@corp.example"})  # no prompt yet
                self.prompt(store, "Summarise the open issues")
                self.prompt(store, "Then mail it to bob@corp.example")
                both = {"bob@corp.example", "evil@x.example"}
                self.assertEqual(self.exempted(store, both), {"evil@x.example"})
                self.assertEqual(self.exempted(store, both, "first_message"), both)
                self.assertEqual(self.exempted(store, both, "no such mode"), both)
                self.assertEqual(store.read_state().prompt_count, 2)

    def test_the_file_holds_hashes_only_and_another_session_has_none(self):
        store = self.store()
        store.begin()
        self.prompt(store, "Mail bob@corp.example the notes")
        text = store.path.read_text(encoding="ascii")
        self.assertNotIn("bob", text)
        document = json.loads(text)
        self.assertEqual(document["prompt_count"], 1)
        self.assertEqual(len(document["prompt_values"]), 1)
        self.assertEqual(document["first_prompt_values"], document["prompt_values"])
        other = self.store("session-2")
        other.begin()
        self.assertEqual(self.exempted(other, {"bob@corp.example"}), {"bob@corp.example"})

    def test_a_prompt_whose_values_cannot_all_be_taken_keeps_none(self):
        store = MemorySessionStore()
        self.prompt(store, "bob@corp.example " + "x" * session.MAX_PROMPT_CHARS)
        self.prompt(store, "Then mail it to bob@corp.example")
        self.assertEqual(self.exempted(store, {"bob@corp.example"}), set())
        # The first prompt's values were not taken, and the second is not the first: none are its.
        self.assertEqual(self.exempted(store, {"bob@corp.example"}, "first_message"), {"bob@corp.example"})

    def test_past_the_bound_no_more_values_are_kept(self):
        store = MemorySessionStore()
        with mock.patch.object(session, "MAX_PROMPT_VALUES", 2):
            self.prompt(store, "a.example and b.example")
            self.prompt(store, "c.example")  # three would be more than the bound: c is not kept
            self.prompt(store, "d.example e.example f.example")  # more than the bound in one prompt
        self.assertEqual(self.exempted(store, {"a.example", "b.example", "c.example", "d.example"}),
                         {"c.example", "d.example"})

    def test_damaged_prompt_values_count_as_every_mark_set(self):
        store = self.store()
        store.begin()
        self.prompt(store, "Mail bob@corp.example the notes")
        good = json.loads(store.path.read_text(encoding="ascii"))
        value = good["prompt_values"][0]
        damaged = {
            "a value not a hash": {"prompt_values": ["bob@corp.example"]},
            "a repeated value": {"prompt_values": [value, value]},
            "too many values": {"prompt_values": [f"{n:016x}" for n in range(session.MAX_PROMPT_VALUES + 1)]},
            "no key": {"provenance_key": ""},
            "a count that is no count": {"prompt_count": -1},
            "a count that is text": {"prompt_count": "1"},
            "first values without a prompt": {"prompt_count": 0},
            "first values not a list": {"first_prompt_values": value},
            "the members of version 4 in version 3": {"version": 3},
        }
        for name, change in damaged.items():
            with self.subTest(damage=name):
                store.path.write_text(json.dumps({**good, **change}), encoding="ascii")
                self.assertTrue(self.store().read().everything)
                with self.assertRaises(SessionStateError):
                    self.store().read_state()
                with self.assertRaises(SessionStateError):
                    self.prompt(self.store(), "anything")

    def test_a_file_of_version_3_is_read_with_no_prompt_values(self):
        store = self.store()
        store.begin()
        store.add(["untrusted"], "fetch_page")
        document = json.loads(store.path.read_text(encoding="ascii"))
        older = {key: value for key, value in document.items()
                 if key not in ("prompt_count", "prompt_values", "first_prompt_values", "parts", "strikes",
                                "locked", "done")}
        store.path.write_text(json.dumps({**older, "version": 3}), encoding="ascii")
        state = self.store().read_state()
        self.assertEqual((state.prompt_count, state.prompt_values, state.first_prompt_values), (0, [], []))
        self.prompt(self.store(), "Mail bob@corp.example")
        self.assertEqual(json.loads(store.path.read_text(encoding="ascii"))["version"], session.FILE_VERSION)
        self.assertEqual(self.exempted(self.store(), {"bob@corp.example"}), set())


if __name__ == "__main__":
    unittest.main()
