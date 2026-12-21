"""`agent-sentinel report`: filters, --show-args, JSON, --follow, --by server, top reasons (cli_report.py)."""

import contextlib
import io
import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from cli_support import TempFolderTest, run_cli
from support import POLICY
from agent_sentinel import Firewall
from agent_sentinel.auditlog import MAX_LINE_BYTES, RecordFilter
from agent_sentinel.cli_report import MAX_TABLE_ROWS, follow


def record(tool="read_file", action="block", event="call", **fields):
    base = {"time": "2026-11-18T10:00:00+00:00", "event": event, "tool": tool, "action": action, "reason": "r"}
    base.update(fields)
    return base


class Filters(TempFolderTest):
    def test_window_budget_releases_evicted_rows_and_never_returns_partial_json(self):
        log = self.write_log("large.jsonl", [record(reason="r" * 500) for _ in range(40)])
        with patch("agent_sentinel.cli_report.MAX_WINDOW_BYTES", 1000):
            self.assertEqual(run_cli("report", log, "--last", "1")[0], 0)
            self.assertEqual(run_cli("report", log, "--last", "0", "--timeline", "1", "--format", "json")[0], 0)
            for flags in (("--last", "2"), ("--last", "0", "--timeline", "2")):
                code, out, err = run_cli("report", log, *flags, "--format", "json")
                self.assertEqual((code, out), (2, ""))
                self.assertIn("window", err)

    def test_trace_and_session_are_exact_even_for_mixed_logs(self):
        base = record(trace="a", session="web", mcp_method="tools/call")
        records = [base, dict(base, trace="ab"), dict(base, trace=["a"]), dict(base, session="worker"),
                   dict(base, mcp_method="tools/list"), dict(base, trace="b"), record()]
        out = self.report(records, "--trace", "a", "--trace", "b", "--session", "web",
                          "--method", "tools/call", "--timeline", "5", "--format", "json")
        data = json.loads(out)
        self.assertEqual([r["trace"] for r in data["timeline"]], ["a", "b"])
        self.assertEqual(data["filter"]["methods"], ["tools/call"])
        self.assertEqual(data["filter"]["sessions"], ["web"])
        self.assertEqual(data["filter"]["traces"], ["a", "b"])
        self.assertIn("session web", self.report(records, "--session", "web"))

    def test_gate_considers_every_match_even_before_the_display_window(self):
        log = self.write_log("audit.jsonl", [record(action="would_block", event="result", session="one"),
                                            record(session="two"), record(action="allow", session="one")])
        options = ("report", log, "--session", "one", "--last", "0", "--timeline", "1", "--format", "json")
        self.assertEqual(run_cli(*options, "--fail-on", "block")[0], 0)
        code, out, _ = run_cli(*options, "--fail-on", "block", "--fail-on", "would_block")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["timeline"][0]["action"], "allow")
        self.assertEqual(run_cli("report", log, "--fail-on", "block")[0], 1)
        self.assertEqual(run_cli("report", log, "--follow", "--fail-on", "block")[0], 2)

    def test_an_unreadable_line_prevents_a_successful_gate(self):
        log = self.write_log("audit.jsonl", [record(), "{"])
        code, out, _ = run_cli("report", log, "--format", "json", "--fail-on", "block")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["unreadable_lines"], 1)

    def test_bad_ranges_and_excessive_retention_are_errors(self):
        log = self.write_log("audit.jsonl", [record()])
        for flags in (("--since", ""), ("--until", ""), ("--since", "2026-10-12", "--until", "2026-10-11"),
                      ("--since", "1h", "--until", "2h"), ("--last", "10001"), ("--trace", " ")):
            with self.subTest(flags=flags):
                self.assertEqual(run_cli("report", log, *flags)[0], 2)

    def test_until_date_excludes_next_midnight_but_exact_timestamp_includes_it(self):
        midnight = datetime(2026, 11, 19).astimezone()
        last_in_day = midnight - timedelta(microseconds=1)
        records = [record(time=last_in_day.isoformat()), record(time=midnight.isoformat())]
        for end, count, bound in (("2026-11-18", 1, last_in_day), (midnight.isoformat(), 2, midnight)):
            out = self.report(records, "--until", end, "--format", "json")
            data = json.loads(out)
            self.assertEqual(data["matching_records"], count)
            self.assertEqual(datetime.fromisoformat(data["filter"]["until"]), bound)

    def report(self, records, *options):
        code, out, err = run_cli("report", self.write_log("audit.jsonl", records), *options)
        self.assertEqual(code, 0, err)
        return out

    def test_the_tool_filter_takes_a_wildcard(self):
        out = self.report([record("read_file"), record("read_dir"), record("send_email")], "--tool", "read_*")
        self.assertIn("Filter: tool read_*", out)
        self.assertIn("2 records (of 3 in the log)", out)
        self.assertNotIn("send_email", out)

    def test_server_action_and_event_filters(self):
        self.assertIn("server files", self.report([record(server="files")], "--se", "files"))
        records = [
            record(server="files", action="allow"), record(server="files"), record(server="mail"),
            record(event="result", tool="fetch_page", server="files"),
        ]
        out = self.report(records, "--server", "files", "--action", "block", "--event", "call")
        self.assertIn("1 records (of 4 in the log)", out)

    def test_since_and_until_choose_a_time_range(self):
        now = datetime.now(timezone.utc)
        old = record(tool="old_tool", time=(now - timedelta(days=3)).isoformat())
        new = record(tool="new_tool", time=(now - timedelta(minutes=5)).isoformat())
        no_time = record(tool="no_time", time="yesterday")
        out = self.report([old, new, no_time], "--since", "1h")
        self.assertIn("new_tool", out)
        self.assertNotIn("old_tool", out)
        self.assertNotIn("no_time", out)  # a time that cannot be read is outside every range
        # A date runs to the end of that day: two days back, so that "five minutes ago" is never inside it,
        # even just after midnight UTC.
        until = (now - timedelta(days=2)).strftime("%Y-%m-%d")
        out = self.report([old, new], "--until", until)
        self.assertNotIn("new_tool", out)
        self.assertIn("old_tool", out)

    def test_a_filter_that_matches_nothing_says_so(self):
        self.assertIn("None of the 1 records matches the filter", self.report([record()], "--tool", "zzz"))

    def test_a_time_that_cannot_be_read_is_an_error(self):
        audit = self.write_log("audit.jsonl", [record()])
        for since in ("soon", "2026-13-45", "99999999999w", "x" * 100):
            with self.subTest(since=since):
                code, _, err = run_cli("report", audit, "--since", since)
                self.assertEqual(code, 2)
                self.assertNotIn("Traceback", err)

    def test_an_unknown_action_is_refused(self):
        code, _, _ = run_cli("report", self.write_log("audit.jsonl", [record()]), "--action", "deny")
        self.assertEqual(code, 2)


class QuickApprovals(TempFolderTest):
    """A dialog refuses an approval that comes sooner than a person can read the question; a command approver
    has no such floor. report counts the approvals that came sooner than that, by approver."""

    def answer(self, approver, seconds, action="allow", **fields):
        return record("send_email", action, "approval", approver=approver, answer_seconds=seconds, **fields)

    def report(self, records, *options):
        code, out, err = run_cli("report", self.write_log("audit.jsonl", records), *options)
        self.assertEqual(code, 0, err)
        return out

    def test_approvals_that_came_sooner_than_a_person_reads_are_counted_by_approver(self):
        records = [self.answer("command", 0.004), self.answer("command", 0.02), self.answer("command", 41.5),
                   self.answer("elicitation", 1.5), self.answer("dialog", 6.0),
                   self.answer("command", 0.001, action="block")]  # a quick "no" is not an approval
        out = self.report(records)
        self.assertIn("\nApprovals: 5 call(s) approved by an approver (command 3, dialog 1, elicitation 1).\n", out)
        self.assertIn("  3 of them came less than 3 seconds after the question was put (command 2, elicitation 1): "
                      "sooner than a person reads one. Expected of a command: approver that is an automated check; "
                      "otherwise look at what answers.\n", out)
        found = json.loads(self.report(records, "--format", "json"))["approvals"]
        self.assertEqual(found, {"approved": 5, "by_approver": {"command": 3, "dialog": 1, "elicitation": 1},
                                 "quick": {"under_seconds": 3.0, "count": 3,
                                           "by_approver": {"command": 2, "elicitation": 1}}})

    def test_a_time_at_the_limit_is_not_quick(self):
        out = self.report([self.answer("command", 3.0)])
        self.assertIn("Approvals: 1 call(s) approved by an approver (command 1).", out)
        self.assertNotIn("sooner than a person", out)

    def test_a_log_without_such_records_reads_as_before(self):
        # Records written before 0.8.0 carry no time: nothing is said of them, and nothing is guessed.
        old = [record("send_email", "allow", "approval", approver="command"), record()]
        out = self.report(old)
        self.assertNotIn("Approvals:", out)
        self.assertEqual(json.loads(self.report(old, "--format", "json"))["approvals"],
                         {"approved": 0, "by_approver": {}, "quick": {"under_seconds": 3.0, "count": 0,
                                                                     "by_approver": {}}})

    def test_the_filters_choose_these_records_too(self):
        records = [self.answer("command", 0.01, server="mail"), self.answer("command", 0.01, server="files")]
        self.assertIn("Approvals: 1 call(s) approved", self.report(records, "--server", "mail"))

    def test_hostile_values_are_not_counted_and_hostile_names_are_shown_printable_and_few(self):
        records = [self.answer("command", value) for value in (True, "0.1", -2, None, [0.1], {"a": 1}, 1e400)]
        records += ['{"time": "t", "event": "approval", "tool": "t", "action": "allow", "reason": "r", '
                    '"approver": "command", "answer_seconds": NaN}']
        self.assertNotIn("Approvals:", self.report(records))
        named = [self.answer(f"n{number}\x1b[2J" + "x" * 500, 0.1) for number in range(200)]
        named += [self.answer(["a list"], 0.1), self.answer(None, 0.1)]
        out = self.report(named)
        self.assertNotIn("\x1b", out)
        (line,) = [line for line in out.splitlines() if line.startswith("Approvals:")]
        self.assertIn("202 call(s) approved", line)
        self.assertIn("(other names)", line)
        self.assertLess(len(line), 2500)
        self.assertLessEqual(len(json.loads(self.report(named, "--format", "json"))["approvals"]["by_approver"]), 17)


class WhatIsShown(TempFolderTest):
    def test_show_args_lists_the_arguments_of_each_block(self):
        with_args = record(args={"path": "/home/me/.ssh/id_rsa"}, rule="deny_args[0]", ref="7f3a9c21")
        audit = self.write_log("audit.jsonl", [with_args])
        _, plain, _ = run_cli("report", audit)
        self.assertNotIn("id_rsa", plain)
        _, out, _ = run_cli("report", audit, "--show-args")
        self.assertIn('args: path="/home/me/.ssh/id_rsa"', out)
        self.assertIn("[deny_args[0]; ref 7f3a9c21]", out)

    def test_after_the_blocks_the_last_line_says_how_to_explain_one(self):
        # 0.64: what to do next, with the log's own path; none without a block, and none in JSON.
        audit = self.write_log("audit.jsonl", [record(rule="deny_args[0]", ref="7f3a9c21")])
        _, out, _ = run_cli("report", audit)
        last = out.splitlines()[-1]
        self.assertTrue(last.startswith("Next: explain one in full: agent-sentinel explain "), last)
        self.assertIn("--ref REF", last)
        self.assertIn("audit.jsonl", last)
        allowed = self.write_log("allowed.jsonl", [record(action="allow")])
        self.assertNotIn("Next:", run_cli("report", allowed)[1])
        self.assertNotIn("Next:", run_cli("report", audit, "--format", "json")[1])

    def test_the_timeline_lists_the_last_records_in_order_one_line_each(self):
        # 0.65: what happened, in the order it happened, for a person reading a session back.
        records = [record("read_file", "allow", time=f"2026-11-18T10:00:0{n}+00:00") for n in range(3)]
        records.append(record("send_email", "block", time="2026-11-18T10:00:05+00:00", rule="flows[0]",
                              ref="7f3a9c21", reason="r\x1b[31m", session="s1"))
        audit = self.write_log("audit.jsonl", records)
        code, out, err = run_cli("report", audit, "--timeline")
        self.assertEqual(code, 0, err)
        lines = [line for line in out.splitlines() if line.startswith("  2026-")]
        self.assertEqual(len(lines), 4, out)
        self.assertIn("Timeline: all 4 matching records, oldest first", out)
        self.assertTrue(lines[0].startswith("  2026-11-18T10:00:00+00:00  allow"))
        self.assertIn("block       call  send_email: r", lines[-1])
        self.assertIn("[flows[0]; ref 7f3a9c21; session s1]", lines[-1])
        self.assertTrue(out.isascii() and "\x1b" not in out)
        code, out, _ = run_cli("report", audit, "--timeline", "2", "--tool", "read_*")
        self.assertIn("Timeline: the last 2 of 3 matching records, oldest first", out)
        self.assertIn("Filter: tool read_*", out)
        self.assertNotIn("send_email", out)

    def test_the_timeline_in_json_and_its_limits(self):
        audit = self.write_log("audit.jsonl", [record("read_file", "allow"), record("send_email", "block")])
        document = json.loads(run_cli("report", audit, "--timeline", "--format", "json")[1])
        self.assertEqual([entry["tool"] for entry in document["timeline"]], ["read_file", "send_email"])
        self.assertNotIn("timeline", json.loads(run_cli("report", audit, "--format", "json")[1]))
        for options, said in ((["--timeline", "--follow"], "give one of the two"),
                              (["--timeline", "10001"], "at most 10000")):
            with self.subTest(options=options):
                code, _, err = run_cli("report", audit, *options)
                self.assertEqual(code, 2)
                self.assertIn(said, err)
        self.assertEqual(run_cli("report", audit, "--timeline", "0")[0], 2)

    def test_the_timeline_reads_the_log_named_after_it_and_refuses_options_it_does_not_print(self):
        # 0.67: "report --timeline LOG" took the log for N.
        audit = self.write_log("audit.jsonl", [record(tool="read_file"), record(tool="send_email", action="allow")])
        code, out, err = run_cli("report", "--timeline", audit)
        self.assertEqual(code, 0, err)
        self.assertIn("send_email", out)
        self.assertEqual(run_cli("report", "--timeline", "1", audit)[0], 0)
        code, _, err = run_cli("report", audit, "--timeline", "x.jsonl")
        self.assertEqual(code, 2)
        self.assertIn("must be a whole number", err)
        code, _, err = run_cli("report")
        self.assertEqual(code, 2)
        self.assertIn("report needs the audit log", err)
        for options in (["--last", "5"], ["--by", "server"]):
            with self.subTest(options=options):
                code, _, err = run_cli("report", audit, "--timeline", *options)
                self.assertEqual(code, 2)
                self.assertIn("which --timeline does not print", err)
                self.assertEqual(run_cli("report", audit, "--timeline", *options, "--format", "json")[0], 0)

    def test_the_next_line_needs_a_block_with_a_reference(self):
        # 0.67: a block written without "ref" (an older version, another program) has none to explain.
        audit = self.write_log("noref.jsonl", [record(tool="read_file")])
        self.assertNotIn("Next: explain one", run_cli("report", audit)[1])
        audit = self.write_log("ref.jsonl", [record(tool="read_file", ref="7f3a9c21")])
        self.assertIn("Next: explain one", run_cli("report", audit)[1])

    def test_a_block_shows_the_mcp_method_and_the_trace_and_json_has_the_policy_too(self):
        trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        proxied = record(rule="deny_args[0]", ref="7f3a9c21", server="files", mcp_method="tools/call", trace=trace,
                         policy="0123456789ab")
        hostile = record(mcp_method="tools/\x1b[31mcall" + "x" * 500, trace=["not", "text"])
        audit = self.write_log("audit.jsonl", [proxied, hostile])
        _, out, _ = run_cli("report", audit)
        self.assertIn(f"[deny_args[0]; ref 7f3a9c21; server files; method tools/call; trace {trace}]", out)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("x" * 200, out)
        blocked = json.loads(run_cli("report", audit, "--format", "json")[1])["blocked"]
        self.assertEqual((blocked[0]["mcp_method"], blocked[0]["trace"], blocked[0]["policy"]),
                         ("tools/call", trace, "0123456789ab"))
        self.assertNotIn("\x1b", json.dumps(blocked, ensure_ascii=False))

    def test_top_reasons_come_with_a_way_to_fix_each(self):
        records = [record(rule="default", reason="no rule for 'x'")] * 3 + [record(rule="tools.delete_*")]
        _, out, _ = run_cli("report", self.write_log("audit.jsonl", records))
        top = out.split("Top reasons for blocks:")[1]
        self.assertLess(top.index("default"), top.index("tools.delete_*"))  # most common first
        self.assertIn("     3  default: no rule for 'x'", top)
        self.assertIn("How to fix:", top)
        self.assertIn('"read_file": "allow"', top)  # one tool: the hint names it

    def test_by_server_groups_the_calls(self):
        records = [record(server="files"), record(server="mail", action="allow"), record()]
        _, out, _ = run_cli("report", self.write_log("audit.jsonl", records), "--by", "server")
        self.assertIn("Tool calls, by server", out)
        names = ("files", "mail", "(no")
        rows = {line.split()[0]: line.split()[1:] for line in out.splitlines() if line.startswith(names)}
        self.assertEqual(rows["files"][:2], ["0", "1"])
        self.assertEqual(rows["mail"][:2], ["1", "0"])
        self.assertIn("(no", rows)

    def test_an_asked_column_appears_only_when_calls_waited_for_approval(self):
        _, out, _ = run_cli("report", self.write_log("a.jsonl", [record()]))
        self.assertNotIn("asked", out)
        _, out, _ = run_cli("report", self.write_log("b.jsonl", [record(action="ask")]))
        self.assertIn("asked", out)
        row = next(line for line in out.splitlines() if line.startswith("read_file"))
        self.assertEqual(row.split()[1:], ["0", "0", "0", "1", "0"])

    def test_a_log_with_very_many_names_is_counted_in_a_bounded_table(self):
        records = [record(tool=f"tool_{number}") for number in range(MAX_TABLE_ROWS + 50)]
        _, out, _ = run_cli("report", self.write_log("audit.jsonl", records), "--last", "0")
        self.assertIn("(other names)", out)
        self.assertLessEqual(sum(1 for line in out.splitlines() if line.startswith("tool_")), MAX_TABLE_ROWS)

    def test_a_line_whose_event_or_action_is_not_text_is_counted_and_never_ends_the_report(self):
        # Anyone who can append to the log can write such a line: it must not blind the report.
        odd = [record(event=value) for value in ({"a": 1}, {}, [], ["call"], 5, None, True)]
        odd += [record(action=value) for value in ({"a": 1}, [], 5, None)]
        odd += [{"event": {}, "action": "note"}, {"event": [], "action": "note", "reason": {}}]
        audit = self.write_log("audit.jsonl", [record(tool="real_tool"), *odd])
        for options in ((), ("--format", "json"), ("--by", "server", "--show-args"), ("--event", "call")):
            with self.subTest(options=options):
                code, out, err = run_cli("report", audit, *options)
                self.assertEqual((code, err), (0, ""))
                self.assertIn("real_tool", out)
        code, out, _ = run_cli("report", audit, "--format", "json")
        data = json.loads(out)
        self.assertEqual(data["format_version"], 1)
        self.assertEqual(data["records"], len(odd) + 1)  # none of them is taken for a chain or session record
        self.assertEqual(data["integrity"]["chain_and_session_records"], 0)

    def test_a_real_log_reads_back(self):
        audit = self.folder / "audit.jsonl"
        firewall = Firewall(POLICY, audit_path=audit, server_name="files")
        firewall.check_call("read_file", {"path": "~/.ssh/id_rsa"})
        firewall.check_call("delete_file", {"path": "a"})
        _, out, _ = run_cli("report", audit, "--show-args")
        self.assertIn("deny_args[0]", out)
        self.assertIn("server files", out)


class JsonOutput(TempFolderTest):
    def test_the_json_is_valid_and_every_field_is_printable(self):
        hostile = record(tool="evil\x1b[2J", reason="r\x1b[31m‮", rule="default", args={"a": "\x07"})
        _, out, _ = run_cli("report", self.write_log("audit.jsonl", [hostile, "not json"]), "--format", "json",
                            "--show-args")
        data = json.loads(out)
        self.assertEqual(data["records"], 1)
        self.assertEqual(data["unreadable_lines"], 1)
        self.assertEqual(data["blocked"][0]["tool"], "evil\\x1b[2J")
        self.assertIn("\\x1b", data["blocked"][0]["reason"])
        self.assertIn("\\u202e", data["blocked"][0]["reason"])
        self.assertEqual(data["blocked"][0]["args"], 'a="\\u0007"')  # arguments are shown as JSON writes them
        self.assertEqual(data["calls"]["evil\\x1b[2J"]["block"], 1)
        self.assertTrue(data["top_reasons"][0]["how_to_fix"])
        self.assertTrue(out.isascii())

    def test_the_json_names_the_filter(self):
        _, out, _ = run_cli("report", self.write_log("audit.jsonl", [record()]), "--format", "json", "--tool", "r*")
        self.assertEqual(json.loads(out)["filter"]["tool"], "r*")


class Follow(TempFolderTest):
    def test_follow_combines_all_three_correlation_filters(self):
        chosen = RecordFilter(sessions=("build",), methods=("tools/call",), traces=("42",))
        out = self.follow_while_writing([
            self.line(tool="unrelated", session="other", mcp_method="tools/call", trace="42"),
            self.line(tool="no_trace", session="build", mcp_method="tools/call"),
            self.line(tool="match_here", session="build", mcp_method="tools/call", trace="42"),
        ], chosen)
        self.assertIn("match_here", out)
        self.assertNotIn("unrelated", out)
        self.assertNotIn("no_trace", out)

    def follow_while_writing(self, lines_to_add, chosen=RecordFilter(), show_args=False, output="text"):
        """Run follow() on a log, appending `lines_to_add` (bytes) one batch per poll, and return what it printed."""
        audit = self.write_log("audit.jsonl", [record(tool="before_follow")])
        batches = list(lines_to_add)
        polls = []

        def sleep(_seconds):
            polls.append(1)
            if batches:
                with open(audit, "ab") as handle:
                    handle.write(batches.pop(0))

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            follow(str(audit), chosen, show_args, output, stop=lambda: len(polls) > len(lines_to_add) + 2, sleep=sleep)
        return out.getvalue()

    def line(self, **fields):
        return (json.dumps(record(**fields)) + "\n").encode()

    def test_new_blocks_are_printed_one_line_each(self):
        out = self.follow_while_writing([
            self.line(tool="read_file", rule="deny_args[0]", ref="7f3a9c21", args={"path": "~/.ssh/id_rsa"}),
            self.line(tool="allowed_tool", action="allow"),
        ], show_args=True)
        self.assertNotIn("before_follow", out)  # only what is added from now on
        self.assertNotIn("allowed_tool", out)  # only blocks
        self.assertIn("BLOCK  call  read_file", out)
        self.assertIn('path="~/.ssh/id_rsa"  [deny_args[0]]  ref 7f3a9c21', out)

    def test_with_an_action_filter_every_matching_record_is_printed(self):
        out = self.follow_while_writing([self.line(tool="allowed_tool", action="allow")],
                                        chosen=RecordFilter(actions=("allow",)))
        self.assertIn("allowed_tool", out)

    def test_a_line_written_in_two_parts_is_read_once_complete(self):
        whole = self.line(tool="split_tool")
        out = self.follow_while_writing([whole[:10], whole[10:]])
        self.assertEqual(out.count("split_tool"), 1)

    def test_a_line_that_is_too_long_is_skipped_and_reported(self):
        long_line = b'{"tool": "' + b"x" * (MAX_LINE_BYTES + 10) + b'"}\n'
        out = self.follow_while_writing([long_line, self.line(tool="after_long")])
        self.assertIn("could not be read", out)
        self.assertIn("after_long", out)

    def test_hostile_fields_are_printed_safely_and_the_line_is_capped(self):
        out = self.follow_while_writing([self.line(tool="evil\x1b[2J" + "y" * 5000, reason="\x07"),
                                         self.line(event={"a": "\x1b[2J"}), self.line(event=[])])
        self.assertNotIn("\x1b", out)
        self.assertTrue(all(len(line) <= 503 for line in out.splitlines()))

    def test_lines_whose_fields_are_not_text_are_followed_without_an_error(self):
        odd = [self.line(event={}), self.line(event=[]), self.line(action={}), self.line(tool={"a": []}),
               self.line(tool="after_the_odd_ones")]
        out = self.follow_while_writing(odd)
        self.assertIn("after_the_odd_ones", out)
        out = self.follow_while_writing(odd, chosen=RecordFilter(actions=("block",)), output="json")
        self.assertIn("after_the_odd_ones", out)

    def test_json_lines_can_be_followed(self):
        out = self.follow_while_writing([self.line(tool="t1")], output="json")
        printed = [json.loads(line) for line in out.splitlines()[1:]]
        self.assertEqual(printed[0]["tool"], "t1")
        self.assertEqual(printed[0]["format_version"], 1)


if __name__ == "__main__":
    unittest.main()
