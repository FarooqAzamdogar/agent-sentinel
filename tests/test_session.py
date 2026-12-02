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
            "another version": json.dumps({**good, "version": 3}).encode(),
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
        # Changed in 0.6: version 2 adds the server and channel of a cause, and the session state.
        store = self.store()
        store.begin()
        store.add(["private"], "read_file")
        document = json.loads(store.path.read_text(encoding="ascii"))
        self.assertEqual(set(document), {"format", "version", "session", "started", "marks", "tails", "counts",
                                         "distinct", "identical", "refusals"})
        self.assertEqual(document["version"], 2)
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
                        ("result", ["the end of a page"]))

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


if __name__ == "__main__":
    unittest.main()
