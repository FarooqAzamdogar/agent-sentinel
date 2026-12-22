"""`agent-sentinel replay`: an audit log's calls decided again under another policy (agent_sentinel/cli_replay.py)."""

import json
import time
import unittest
import weakref
from unittest import mock

from cli_support import TempFolderTest, run_cli
import support
from support import INJECTION
from agent_sentinel import Firewall, Policy, auditlog, cli_replay, templates
from agent_sentinel.firewall import MAX_LOGGED_ARGS_CHARS

TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"

OLD = {"default": "allow", "tools": {"delete_file": "block", "send_email": "ask"}}
# What a stricter or looser policy says about the same calls.
STRICTER = {"default": "allow", "tools": {"delete_file": "block", "send_email": "ask", "read_file": "block"}}
LOOSER = {"default": "allow", "tools": {"send_email": "ask"}}
ASKS_FOR_READS = {"default": "allow", "tools": {"delete_file": "block", "send_email": "ask", "read_file": "ask"}}
# A flow: once something private was read, nothing goes out.
FLOW = {
    "default": "allow",
    "tools": {"read_file": {"action": "allow", "labels": ["private"]},
              "send_email": {"action": "allow", "labels": ["sink"]}},
    "flows": [{"after": ["private"], "then": "sink", "action": "block"}],
}


class ReplayTest(TempFolderTest):
    def setUp(self):
        super().setUp()
        self.audit = self.folder / "audit.jsonl"
        self.old = self.write("old.json", OLD)

    def firewall(self, policy=None, **options):
        """A firewall that writes the log, as a proxy (or, with server_name a host's name, a hook) does."""
        options.setdefault("server_name", "files")
        path = self.old if policy is None else self.write("written-with.json", policy)
        return Firewall(Policy.from_file(path), audit_path=self.audit, **options)

    def replay(self, policy, *extra):
        path = self.write("new.json", policy) if isinstance(policy, dict) else policy
        return run_cli("replay", self.audit, "--policy", path, *extra)

    def replay_json(self, policy, *extra):
        code, out, err = self.replay(policy, "--format", "json", *extra)
        self.assertNotIn(code, (2,), err)
        return code, json.loads(out)


class WhatChanges(ReplayTest):
    def test_a_call_the_new_policy_blocks_is_listed_with_both_verdicts(self):
        firewall = self.firewall()
        firewall.check_call("read_file", {"path": "notes.txt"})
        firewall.check_call("list_files", {"path": "."})
        code, out, err = self.replay(STRICTER)
        self.assertEqual(code, 1, err)
        self.assertIn("read_file", out)
        self.assertIn("allow -> block", out)
        self.assertIn("tools.read_file", out)
        self.assertNotIn("list_files", out.split("Calls:")[0])
        self.assertIn("1 unchanged", out)
        self.assertIn("1 changed", out)

    def test_a_call_the_new_policy_allows_is_listed_with_the_ref_the_agent_was_shown(self):
        decision = self.firewall().check_call("delete_file", {"path": "old.log"})
        code, out, _ = self.replay(LOOSER)
        self.assertEqual(code, 1)
        self.assertIn("block -> allow", out)
        self.assertIn(f"ref {decision.ref}", out)

    def test_ask_is_a_verdict_of_its_own(self):
        firewall = self.firewall()
        pending = firewall.check_call("send_email", {"to": "bob@example.com"}, defer_ask=True)
        firewall.finish_approval(pending, True, "dialog")
        firewall.check_call("read_file", {"path": "a.txt"})
        code, out, _ = self.replay({"default": "allow"})
        self.assertEqual(code, 1)
        self.assertIn("ask -> allow", out)
        code, out, _ = self.replay(ASKS_FOR_READS)
        self.assertIn("allow -> ask", out)
        self.assertIn("1 changed", out)

    def test_nothing_changes_exits_0_and_says_so(self):
        firewall = self.firewall()
        firewall.check_call("read_file", {"path": "a.txt"})
        firewall.check_call("delete_file", {"path": "a.txt"})
        code, out, _ = self.replay(OLD)
        self.assertEqual(code, 0, out)
        self.assertIn("No verdict would change", out)
        self.assertIn("2 unchanged", out)

    def test_a_log_with_no_calls_exits_0(self):
        self.firewall().scan_result("read_file", "plain text")
        code, out, _ = self.replay(OLD)
        self.assertEqual(code, 0, out)
        self.assertIn("no calls", out)

    def test_the_text_lists_the_first_changes_and_json_lists_them_all(self):
        firewall = self.firewall()
        for number in range(3):
            firewall.check_call("read_file", {"path": f"{number}.txt"})
        with mock.patch.object(cli_replay, "SHOWN_CHANGES", 2):
            code, out, _ = self.replay(STRICTER)
            self.assertIn("... and 1 more", out)
            _, data = self.replay_json(STRICTER)
        self.assertEqual(code, 1)
        self.assertEqual(len(data["changes"]), 3)


class ThePolicyThatWroteTheLog(ReplayTest):
    """Replayed under the policy that wrote it, a log changes nothing: what the replay keeps of a session is
    what the firewall kept."""

    def test_calls_asks_flows_and_rate_limits_change_nothing(self):
        policy = {
            **FLOW, "tools": {**FLOW["tools"], "delete_file": "block", "publish": "ask"},
            "limits": {"max_calls_per_minute": 4},
        }
        firewall = self.firewall(policy)
        firewall.check_call("send_email", {"to": "a@example.com"})
        decision = firewall.check_call("read_file", {"path": "secret.txt"})
        firewall.mark_delivered("read_file", args={"path": "secret.txt"}, decision=decision)
        firewall.check_call("send_email", {"to": "b@example.com"})  # the flow blocks it
        firewall.check_call("delete_file", {"path": "x"})
        pending = firewall.check_call("publish", {"what": "x"}, defer_ask=True)
        firewall.finish_approval(pending, False, "dialog")
        pending = firewall.check_call("publish", {"what": "x"}, defer_ask=True)  # approval memory refuses it
        firewall.check_call("list_files", {"path": "."})  # over the rate limit
        code, out, err = self.replay(self.folder / "written-with.json")
        self.assertEqual(code, 0, out + err)
        self.assertIn("7 unchanged", out)

    def test_a_hook_log_of_everyday_commands_changes_nothing(self):
        policy = templates.template("claude-code")
        firewall = self.firewall(policy, server_name="claude-code", session_id="s-1")
        calls = [
            ("Bash", {"command": "git status"}), ("Bash", {"command": "ls -la"}),
            ("Bash", {"command": "python -m pytest -q"}), ("Read", {"file_path": "README.md"}),
            ("Grep", {"pattern": "TODO", "path": "src"}), ("Bash", {"command": "cat ~/.ssh/id_rsa"}),
            ("WebFetch", {"url": "https://docs.python.org/3/", "prompt": "summarize"}),
            ("Edit", {"file_path": "src/app.py", "old_string": "a", "new_string": "b"}),
        ]
        for tool, args in calls:
            decision = firewall.check_call(tool, args, defer_ask=True)
            if decision.pending:
                firewall.finish_approval(decision, False, "the hook: no prompt", asked=False)
        code, out, err = self.replay(self.folder / "written-with.json")
        self.assertEqual(code, 0, out + err)
        self.assertIn(f"{len(calls)} unchanged", out)

    def test_monitor_mode_records_change_nothing(self):
        firewall = self.firewall(monitor=True)
        firewall.check_call("delete_file", {"path": "x"})
        firewall.check_call("read_file", {"path": "x"})
        code, out, _ = self.replay(OLD)
        self.assertEqual(code, 0, out)
        code, out, _ = self.replay(LOOSER)
        self.assertIn("block -> allow", out)


class TheSession(ReplayTest):
    def test_a_flow_sees_the_marks_of_what_the_session_read_before(self):
        firewall = self.firewall()
        firewall.check_call("read_file", {"path": "secret.txt"})
        firewall.check_call("send_email", {"to": "a@example.com"}, defer_ask=True)
        _, data = self.replay_json(FLOW)
        self.assertEqual([(c["tool"], c["old"], c["new"]) for c in data["changes"]],
                         [("send_email", "ask", "block")])
        self.assertIn("flows", data["changes"][0]["rule_now"])

    def test_injection_mark_at_reads_the_findings_the_log_has_of_a_result(self):
        policy = {"default": "allow", "tools": {"send_email": {"action": "allow", "labels": ["sink"]}},
                  "flows": [{"after": ["untrusted"], "then": "sink", "action": "block"}],
                  "injection": {"block_severity": None}}
        firewall = self.firewall(policy)
        decision = firewall.check_call("fetch_page", {"url": "https://example.com"})
        checked = firewall.check_result("fetch_page", "A page. " + INJECTION, call_id=decision.call_id)
        firewall.mark_delivered("fetch_page", args={"url": "https://example.com"}, decision=checked.decision)
        firewall.check_call("send_email", {"to": "bob@example.com"})
        marking = {**policy, "injection": {"block_severity": None, "mark_at": "medium"}}
        _, data = self.replay_json(marking)
        self.assertEqual([(c["tool"], c["old"], c["new"]) for c in data["changes"]],
                         [("send_email", "allow", "block")])
        self.assertEqual(self.replay(policy)[0], 0)

    def test_a_result_the_log_says_was_withheld_gives_no_marks(self):
        firewall = self.firewall()
        decision = firewall.check_call("read_file", {"path": "secret.txt"})
        firewall.refuse("read_file", "withheld", event="result", rule="secrets.in_results", call_id=decision.call_id)
        pending = firewall.check_call("send_email", {"to": "a@example.com"}, defer_ask=True)
        firewall.finish_approval(pending, True, "dialog")
        _, data = self.replay_json(FLOW)
        self.assertEqual([(c["tool"], c["new"]) for c in data["changes"]], [("send_email", "allow")])
        self.assertEqual(data["results"], 1)

    def test_a_call_the_new_policy_blocks_never_ran_and_gives_no_marks(self):
        firewall = self.firewall()
        firewall.check_call("read_file", {"path": "secret.txt"})
        firewall.check_call("send_email", {"to": "a@example.com"}, defer_ask=True)
        blocked_reads = {**FLOW, "tools": {**FLOW["tools"], "read_file": "block"}}
        _, data = self.replay_json(blocked_reads)
        self.assertEqual([(c["tool"], c["new"]) for c in data["changes"]],
                         [("read_file", "block"), ("send_email", "allow")])

    def test_sessions_are_replayed_apart(self):
        self.firewall(session_id="one").check_call("read_file", {"path": "secret.txt"})
        self.firewall(session_id="two").check_call("send_email", {"to": "a@example.com"}, defer_ask=True)
        _, data = self.replay_json(FLOW)
        self.assertEqual([(c["tool"], c["new"], c["session"]) for c in data["changes"]],
                         [("send_email", "allow", "two")])

    def test_rate_limits_count_calls_by_the_time_they_were_logged(self):
        records = [{"time": f"2026-12-09T10:{minute:02d}:00+00:00", "server": "files", "session": "s",
                    "event": "call", "tool": "read_file", "action": "allow", "args": {"path": "a"}}
                   for minute in (0, 5, 10)]
        self.audit = self.write_log("audit.jsonl", records)
        limited = {"default": "allow", "limits": {"max_calls_per_minute": 1}}
        code, out, err = self.replay(limited)
        self.assertEqual(code, 0, out + err)
        crowded = [dict(record, time="2026-12-09T10:00:00+00:00") for record in records]
        self.audit = self.write_log("audit.jsonl", crowded)
        _, data = self.replay_json(limited)
        self.assertEqual([c["new"] for c in data["changes"]], ["block", "block"])

    def test_a_call_cursor_reports_twice_is_counted_once(self):
        firewall = self.firewall(server_name="cursor", session_id="c-1")
        for event in ("preToolUse", "beforeShellExecution"):
            with firewall.call_origin(None, {"hook_event": event}):
                firewall.check_call("Shell", {"command": "git status"}, call_id="tool-1")
        code, out, err = self.replay({"default": "allow", "limits": {"max_calls_per_session": 1}})
        self.assertEqual(code, 0, out + err)

    def test_an_answer_in_the_log_is_the_answer_in_the_replay(self):
        firewall = self.firewall()
        pending = firewall.check_call("send_email", {"to": "a@example.com"}, defer_ask=True)
        firewall.finish_approval(pending, True, "dialog")
        firewall.check_call("read_file", {"path": "secret.txt"})
        # Approved, the e-mail went out before the read: the flow has nothing to block.
        _, data = self.replay_json({**FLOW, "tools": {**FLOW["tools"], "send_email": {
            "action": "ask", "labels": ["sink"]}}})
        self.assertEqual(data["changed"], 0)


class WhatCannotBeReplayed(ReplayTest):
    def test_calls_without_logged_arguments_are_counted_not_guessed(self):
        firewall = self.firewall(log_args=False)
        firewall.check_call("read_file", {"path": "a"})
        firewall.check_call("read_file", {"path": "b"})
        code, out, _ = self.replay(STRICTER)
        self.assertEqual(code, 1)
        self.assertIn("2 not replayed", out)
        self.assertIn("arguments not logged: 2", out)
        self.assertNotIn("allow -> block", out)

    def test_redacted_arguments_are_not_replayed(self):
        policy = {"default": "allow", "secrets": {"in_arguments": "allow"}}
        self.firewall(policy).check_call("http_get", {"url": "https://example.com/", "auth": TOKEN})
        code, out, _ = self.replay(policy)
        self.assertEqual(code, 1)
        self.assertIn("arguments redacted: 1", out)
        self.assertNotIn(TOKEN, out)

    def test_arguments_too_long_to_log_are_not_replayed(self):
        self.firewall().check_call("write_file", {"text": "x" * (MAX_LOGGED_ARGS_CHARS + 10)})
        code, out, _ = self.replay(OLD)
        self.assertEqual(code, 1)
        self.assertIn("arguments too long to log: 1", out)

    def test_a_block_decided_before_the_policy_is_counted_apart(self):
        self.firewall().refuse("hidden_tool", "no tools/list showed it", rule="quarantine")
        code, out, _ = self.replay(OLD)
        self.assertEqual(code, 1)
        self.assertIn("decided by a check the log cannot replay: 1", out)

    def test_results_are_counted_and_taken_as_logged(self):
        firewall = self.firewall()
        decision = firewall.check_call("read_file", {"path": "a"})
        firewall.scan_result("read_file", "plain text", call_id=decision.call_id)
        code, data = self.replay_json(OLD)
        self.assertEqual(code, 0)
        self.assertEqual(data["results"], 1)


class Requests(ReplayTest):
    """What the client and the servers sent besides calls: the policy's client_requests and server_requests."""

    SECTIONS = {"default": "allow", "client_requests": {"completion/complete": "block"},
                "server_requests": {"sampling/createMessage": "block"}}

    def refused_as_the_proxy_refuses(self, firewall):
        """A client's request and a server's, refused by their sections as mcp_proxy logs them."""
        verdict = firewall.policy.client_request_verdict("completion/complete")
        firewall.block("completion/complete", verdict.reason, event="client_request", public_reason=verdict.public,
                       rule=verdict.rule)
        verdict = firewall.policy.server_request_verdict("sampling/createMessage")
        firewall.block("server:sampling/createMessage", verdict.reason, "server_request", rule=verdict.rule)

    def record(self, event, tool, action="block", rule=None, server="files"):
        return {"time": "2026-12-09T10:00:00+00:00", "event": event, "server": server, "tool": tool,
                "action": action, "rule": rule}

    def test_requests_the_sections_refused_are_decided_again(self):
        firewall = self.firewall(self.SECTIONS)
        firewall.check_call("read_file", {"path": "a.txt"})
        self.refused_as_the_proxy_refuses(firewall)
        code, out, _ = self.replay({"default": "allow"})
        self.assertEqual(code, 1, out)
        self.assertIn("client request completion/complete  block -> allow  (now: (none); "
                      "then: client_requests.completion/complete)", out)
        self.assertIn("server request server:sampling/createMessage  block -> allow", out)
        self.assertIn("Calls: 1 in the log: 1 unchanged", out)
        self.assertIn("Requests (client_requests, server_requests): 2 in the log: 0 unchanged, 2 changed", out)
        code, out, _ = self.replay(self.SECTIONS)
        self.assertEqual(code, 0, out)
        self.assertIn("No verdict would change", out)
        self.assertIn("2 in the log: 2 unchanged", out)

    def test_a_log_of_requests_alone_is_replayed(self):
        self.refused_as_the_proxy_refuses(self.firewall(self.SECTIONS))
        code, data = self.replay_json({"default": "allow", "client_requests": {"*": "block"}})
        self.assertEqual(code, 1)
        self.assertEqual(data["calls"], 0)
        requests = data["requests"]
        self.assertEqual((requests["in_log"], requests["replayed"], requests["unchanged"], requests["changed"]),
                         (2, 2, 1, 1))
        self.assertEqual(requests["changes_by_kind"], {"block -> allow": 1})
        change = requests["changes"][0]
        self.assertEqual((change["event"], change["tool"], change["old"], change["new"], change["rule_then"]),
                         ("server_request", "server:sampling/createMessage", "block", "allow",
                          "server_requests.sampling/createMessage"))
        self.assertIsNotNone(change["ref"])

    def test_a_request_the_scan_let_through_is_refused_by_a_new_section(self):
        self.audit = self.write_log("audit.jsonl", [
            self.record("server_request", "server:notifications/message", action="allow"),
            self.record("server_request", "server:notifications/message", action="note"),  # decides nothing
        ])
        code, out, _ = self.replay({"default": "allow", "server_requests": {"notifications/*": "block"}})
        self.assertEqual(code, 1)
        self.assertIn("server:notifications/message  allow -> block  (now: server_requests.notifications/*", out)
        self.assertIn("1 in the log: 0 unchanged, 1 changed", out)
        self.assertEqual(self.replay({"default": "allow"})[0], 0)

    def test_the_hook_s_elicitation_is_decided_by_server_requests(self):
        self.audit = self.write_log("audit.jsonl", [
            self.record("server_request", "docs:elicitation/create", rule="server_requests.elicitation/create",
                        server="claude-code"),
        ])
        code, out, _ = self.replay({"default": "allow"})
        self.assertEqual(code, 1)
        self.assertIn("server request docs:elicitation/create  block -> allow", out)
        self.assertEqual(self.replay({"default": "allow", "server_requests": {"*": "block"}})[0], 0)

    def test_a_request_refused_by_another_check_is_counted_not_guessed(self):
        firewall = self.firewall(self.SECTIONS)
        firewall.refuse("server:sampling/createMessage", "the whole server is quarantined", event="server_request",
                        rule="quarantine")
        firewall.block("server:elicitation/create", "it asks for a password", event="server_request",
                       rule="elicitation.secret_field")
        firewall.refuse("completion/complete", "too many requests are waiting", event="client_request",
                        rule="malformed")
        code, out, _ = self.replay({"default": "allow"})
        self.assertEqual(code, 1)
        self.assertNotIn("->", out.split("Requests")[0])
        self.assertIn("3 in the log: 0 unchanged, 0 changed, 3 not replayed", out)
        self.assertIn("decided by a check the log cannot replay: 3", out)

    def test_a_request_whose_method_cannot_be_told_is_counted_not_guessed(self):
        self.audit = self.write_log("audit.jsonl", [
            self.record("client_request", "m" * 200 + "...", rule="client_requests.*"),  # shortened by the proxy
            self.record("server_request", "sampling/createMessage", rule="server_requests.*"),  # no "server:"
            self.record("server_request", "server:", rule="server_requests.*"),
            self.record("client_request", {"not": "text"}, rule="client_requests.*"),
        ])
        code, out, _ = self.replay({"default": "allow"})
        self.assertEqual(code, 1)
        self.assertIn("a request whose method the log does not tell: 4", out)
        self.assertNotIn("->", out)

    def test_the_method_a_record_names_whole_is_read_where_the_tool_label_was_cut(self):
        long_method = "x/" + "m" * 120  # within the method limit, past nothing: but the label may be anything
        record = dict(self.record("client_request", "m" * 200 + "...", rule="client_requests.*"),
                      mcp_method=long_method)
        hostile = dict(self.record("client_request", "m" * 200 + "...", rule="client_requests.*"),
                       mcp_method="y" * 1000)  # longer than any method the proxy names: not read
        self.audit = self.write_log("audit.jsonl", [record, hostile])
        code, data = self.replay_json({"default": "allow"})
        self.assertEqual(code, 1)
        requests = data["requests"]
        self.assertEqual((requests["changed"], requests["not_replayed_by_reason"]),
                         (1, {"a request whose method the log does not tell": 1}))
        self.assertEqual(self.replay_json({"default": "allow", "client_requests": {"x/*": "block"}})[1]
                         ["requests"]["unchanged"], 1)

    def test_a_request_monitor_mode_let_through_was_refused(self):
        self.refused_as_the_proxy_refuses(self.firewall(self.SECTIONS, monitor=True))
        code, out, _ = self.replay(self.SECTIONS)
        self.assertEqual(code, 0, out)
        code, out, _ = self.replay({"default": "allow"})
        self.assertIn("2 changed (block -> allow 2)", out)


class FailingClosed(ReplayTest):
    def test_a_broken_chain_is_refused(self):
        firewall = self.firewall()
        firewall.check_call("read_file", {"path": "a"})
        firewall.check_call("read_file", {"path": "b"})
        lines = self.audit.read_text(encoding="utf-8").splitlines(keepends=True)
        self.audit.write_text("".join(line.replace('"path": "a"', '"path": "c"') for line in lines),
                              encoding="utf-8")
        code, out, err = self.replay(STRICTER)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("audit verify", err)

    def test_an_unreadable_line_is_refused(self):
        self.audit = self.write_log("audit.jsonl", [
            {"time": "2026-12-09T10:00:00+00:00", "event": "call", "tool": "a", "action": "allow", "args": {}},
            "{not json",
        ])
        code, out, err = self.replay(OLD)
        self.assertEqual(code, 2)
        self.assertIn("line 2", err)

    def test_a_call_whose_time_cannot_be_read_is_refused(self):
        self.audit = self.write_log("audit.jsonl", [
            {"time": "yesterday", "event": "call", "tool": "a", "action": "allow", "args": {}},
        ])
        code, _, err = self.replay(OLD)
        self.assertEqual(code, 2)
        self.assertIn("time", err)

    def test_a_log_over_the_size_limit_is_refused_before_it_is_read(self):
        self.firewall().check_call("read_file", {"path": "a"})
        with mock.patch.object(cli_replay, "MAX_REPLAY_BYTES", 10):
            code, _, err = self.replay(OLD)
        self.assertEqual(code, 2)
        self.assertIn("larger than", err)

    def test_too_many_records_are_refused(self):
        firewall = self.firewall()
        for number in range(3):
            firewall.check_call("read_file", {"path": str(number)})
        with mock.patch.object(cli_replay, "MAX_REPLAYED_RECORDS", 2):
            code, _, err = self.replay(OLD)
        self.assertEqual(code, 2)
        self.assertIn("--since", err)

    def test_too_many_sessions_are_refused(self):
        for number in range(3):
            self.firewall(session_id=f"s{number}").check_call("read_file", {"path": "a"})
        with mock.patch.object(cli_replay, "MAX_SESSIONS", 2):
            code, _, err = self.replay(OLD)
        self.assertEqual(code, 2)
        self.assertIn("sessions", err)

    def test_an_invalid_policy_or_a_missing_log_is_an_error(self):
        self.firewall().check_call("read_file", {"path": "a"})
        self.assertEqual(self.replay({"default": "maybe"})[0], 2)
        self.assertEqual(run_cli("replay", self.folder / "missing.jsonl", "--policy", self.old)[0], 2)
        self.assertEqual(run_cli("replay", self.folder, "--policy", self.old)[0], 2)
        self.assertEqual(run_cli("replay", self.audit)[0], 2)  # --policy is required

    def test_it_runs_nothing_and_writes_nothing(self):
        self.firewall().check_call("delete_file", {"path": "a"})
        before = self.audit.read_bytes()
        files = sorted(self.folder.iterdir())
        self.replay(LOOSER)
        self.assertEqual(self.audit.read_bytes(), before)
        self.assertEqual(sorted(self.folder.iterdir()), sorted(files + [self.folder / "new.json"]))

    def test_a_log_0_5_wrote_is_replayed_with_a_note(self):
        self.audit = self.write_log("audit.jsonl", [
            {"time": "2026-12-09T10:00:00+00:00", "event": "call", "tool": "read_file", "action": "allow",
             "args": {"path": "a"}},
        ])
        code, out, _ = self.replay(STRICTER)
        self.assertEqual(code, 1)
        self.assertIn("allow -> block", out)
        self.assertIn("no hash chain", out)  # the integrity line says the chain could not be checked

    def test_since_replays_only_later_records(self):
        self.audit = self.write_log("audit.jsonl", [
            {"time": f"2026-12-0{day}T10:00:00+00:00", "event": "call", "tool": "read_file", "action": "allow",
             "args": {"path": "a"}} for day in (1, 8)
        ])
        _, data = self.replay_json(STRICTER, "--since", "2026-12-05")
        self.assertEqual((data["calls"], data["before_since"]), (1, 1))
        self.assertEqual(self.replay(STRICTER, "--since", "someday")[0], 2)
        self.assertEqual(self.replay(STRICTER, "--since", "")[0], 2)


class Bounds(ReplayTest):
    """A replay's time and memory are bounded by its bounds, whatever the calls of the log hold."""

    @staticmethod
    def call(number, args, tool="write_note"):
        return {"time": f"2026-12-09T10:{number // 60 % 60:02d}:{number % 60:02d}+00:00", "event": "call",
                "server": "notes", "session": "s", "tool": tool, "action": "allow", "call_id": f"c{number}",
                "args": args}

    def test_a_log_of_large_calls_is_replayed_within_a_fixed_time(self):
        # Arguments of many small JSON values, just under the logging limit, cost the most to check.
        args = {"a": [{} for _ in range((MAX_LOGGED_ARGS_CHARS - 2_000) // 4)]}
        self.audit = self.write_log("audit.jsonl", [self.call(number, args) for number in range(8)])
        started = time.monotonic()
        code, data = self.replay_json({"default": "allow"})
        self.assertLess(time.monotonic() - started, support.time_limit(10))
        self.assertEqual((code, data["unchanged"]), (0, 8))

    def test_no_call_keeps_its_arguments_once_it_is_checked(self):
        """Its memory grows with the sessions, not with the arguments of the calls it checked."""
        class Arguments(dict):  # a dict that a weak reference can follow
            pass

        kept = []
        read = auditlog.iter_records

        def records(path, on_line=None):
            for record in read(path, on_line=on_line):
                # The call before the last is behind the replay: nothing may hold its arguments any more.
                kept.append(sum(alive() is not None for alive in alive_args[:-1]))
                if isinstance(record, dict) and isinstance(record.get("args"), dict):
                    record["args"] = Arguments(record["args"])
                    alive_args.append(weakref.ref(record["args"]))
                yield record

        alive_args = []
        firewall = self.firewall(FLOW)
        for number in range(30):
            firewall.check_call("read_file", {"path": f"{number}.txt", "padding": "x" * 1000})
        firewall.check_call("send_email", {"to": "bob@example.com"})
        with mock.patch.object(auditlog, "iter_records", records):
            code, out, _ = self.replay(FLOW)
        # The reads' results reach the agent in the replay (none was delivered when the log was written), and the
        # marks they set, worked out when each read was checked, stop the e-mail.
        self.assertEqual(code, 1, out)
        self.assertIn("send_email  allow -> block", out)
        self.assertEqual(len(alive_args), 31)
        self.assertEqual(max(kept), 0)

    def test_more_arguments_than_one_replay_checks_are_refused(self):
        self.audit = self.write_log("audit.jsonl", [self.call(number, {"text": "x" * 100}) for number in range(3)])
        with mock.patch.object(cli_replay, "MAX_REPLAYED_ARGUMENT_CHARS", 250):
            code, out, err = self.replay(OLD)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("MiB of arguments", err)
        self.assertIn("--since", err)
        self.assertEqual(self.replay(OLD)[0], 0)


class Output(ReplayTest):
    def test_json_carries_the_counts_and_each_change(self):
        firewall = self.firewall()
        firewall.check_call("read_file", {"path": "a"})
        blocked = firewall.check_call("delete_file", {"path": "a"})
        self.firewall(log_args=False).check_call("read_file", {"path": "b"})
        code, data = self.replay_json({"default": "allow", "tools": {"read_file": "block"}})
        self.assertEqual(code, 1)
        self.assertEqual(data["format_version"], 1)
        self.assertEqual((data["calls"], data["replayed"], data["unchanged"], data["changed"]), (3, 2, 0, 2))
        self.assertEqual(data["changes_by_kind"], {"allow -> block": 1, "block -> allow": 1})
        self.assertEqual(data["not_replayed_by_reason"], {"arguments not logged": 1})
        change = data["changes"][1]
        self.assertEqual((change["tool"], change["old"], change["new"], change["ref"], change["server"]),
                         ("delete_file", "block", "allow", blocked.ref, "files"))
        self.assertEqual(change["rule_then"], "tools.delete_file")
        self.assertIn("time", change)
        self.assertEqual(data["integrity"]["state"], "intact")

    def test_it_says_which_policy_decided_the_calls_then(self):
        self.firewall().check_call("read_file", {"path": "a"})  # under old.json
        blocked = self.firewall().check_call("delete_file", {"path": "a"})
        self.firewall(STRICTER).check_call("read_file", {"path": "b"})  # under another file
        Firewall(Policy.from_dict(OLD), audit_path=self.audit, server_name="files").check_call(
            "read_file", {"path": "c"})  # a policy built in code names none
        code, data = self.replay_json(self.old)
        self.assertEqual(data["policies_then"], {"same": 2, "other": 1, "none": 1})
        code, out, _ = self.replay(self.old)
        self.assertIn("Decided then under this policy file: 2; under another: 1; naming no policy: 1 (a record of a "
                      "release before 0.15.0", out)
        code, data = self.replay_json(LOOSER)
        (change,) = [change for change in data["changes"] if change["ref"] == blocked.ref]
        self.assertEqual(change["policy_then"], Policy.from_file(self.old).source_sha256[:12])

    def test_hostile_text_in_the_log_is_shown_printable(self):
        self.firewall().check_call("read\x1b[2Jfile\x07", {"path": "a"})
        code, out, _ = self.replay({"default": "block"})
        self.assertEqual(code, 1)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)
        code, out, _ = self.replay({"default": "block"}, "--format", "json")
        self.assertNotIn("\x1b", out)

    def test_it_is_a_command_with_help(self):
        code, out, _ = run_cli("replay", "--help")
        self.assertEqual(code, 0)
        self.assertIn("--policy", out)
        self.assertIn("exit codes", out)


if __name__ == "__main__":
    unittest.main()
