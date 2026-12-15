"""Tests for limits.max_result_bytes (0.25): a result larger than the model should read at once is withheld."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from test_proxy import Harness, call, request, text_result
from agent_sentinel import Firewall, Policy, PolicyError
from agent_sentinel.fix_hints import classify, fix_hint
from agent_sentinel.policy import RESULT_BYTES_LIMIT, RESULT_SESSION_BYTES_LIMIT


def size_of(value):
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


class ResultSize(unittest.TestCase):
    def setUp(self):
        folder = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, folder, True)
        self.audit = folder / "audit.jsonl"

    def harness(self, limit, monitor=False):
        policy = Policy.from_dict({"default": "allow", "limits": {"max_result_bytes": limit}})
        h = Harness(Firewall(policy, monitor=monitor, audit_path=self.audit))
        h.list_tools("read_file")
        return h

    def blocks(self):
        lines = self.audit.read_text(encoding="utf-8").splitlines()
        return [record for record in map(json.loads, lines) if record["action"] in ("block", "would_block")]

    def test_a_result_up_to_the_limit_is_delivered_and_a_larger_one_withheld(self):
        small = text_result("a" * 100)
        h = self.harness(size_of(small))
        delivered = h.round_trip(call(1, "read_file", {"path": "a"}), small)
        self.assertEqual(delivered["result"], small)
        large = text_result("a" * 101)
        withheld = h.round_trip(call(2, "read_file", {"path": "b"}), large)
        self.assertTrue(withheld["result"]["isError"])
        self.assertNotIn("a" * 101, json.dumps(withheld))
        self.assertIn("larger than the policy allows", withheld["result"]["content"][0]["text"])
        (record,) = self.blocks()
        self.assertEqual(record["rule"], RESULT_BYTES_LIMIT)
        self.assertIn(f"{size_of(large)} bytes", record["reason"])

    def test_bytes_are_counted_in_utf8_and_errors_count_too(self):
        h = self.harness(200)
        wide = text_result("é" * 100)  # 100 characters, 200 bytes of text
        self.assertTrue(h.round_trip(call(1, "read_file", {}), wide)["result"]["isError"])
        error = {"content": [{"type": "text", "text": "x" * 500}], "isError": True}
        withheld = h.round_trip(call(2, "read_file", {}), error)
        self.assertIn("larger than the policy allows", withheld["result"]["content"][0]["text"])

    def test_a_json_rpc_error_in_place_of_the_result_is_limited_too(self):
        # The model reads an error's message and data as well: a server must not get round the limit with one.
        h = self.harness(200)
        h.from_client(call(1, "read_file", {}))
        h.sent_to_server()
        h.from_server({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "m" * 500, "data": "d" * 500}})
        (answer,) = h.sent_to_client()
        self.assertNotIn("m" * 500, json.dumps(answer))
        self.assertNotIn("d" * 500, json.dumps(answer))
        self.assertEqual([record["rule"] for record in self.blocks()], [RESULT_BYTES_LIMIT])
        h.from_client(call(2, "read_file", {}))
        h.sent_to_server()
        small = {"jsonrpc": "2.0", "id": 2, "error": {"code": -32000, "message": "not found"}}
        h.from_server(small)
        (answer,) = h.sent_to_client()
        self.assertEqual(answer["error"]["message"], "not found")

    def test_a_resource_and_a_prompt_are_limited_too(self):
        h = self.harness(100)
        h.from_client(request(1, "resources/read", {"uri": "file:///notes.txt"}))
        h.sent_to_server()
        h.from_server({"jsonrpc": "2.0", "id": 1, "result": {"contents": [
            {"uri": "file:///notes.txt", "mimeType": "text/plain", "text": "n" * 500}]}})
        (answer,) = h.sent_to_client()
        self.assertNotIn("n" * 500, json.dumps(answer))
        self.assertEqual([record["rule"] for record in self.blocks()], [RESULT_BYTES_LIMIT])

    def test_a_list_is_not_a_result_the_limit_reads(self):
        h = self.harness(10)
        listed = h.list_tools("read_file", "write_file", msg_id="again")
        self.assertEqual(len(listed["result"]["tools"]), 2)

    def test_monitor_mode_delivers_it_and_records_it(self):
        h = self.harness(10, monitor=True)
        result = text_result("z" * 50)
        self.assertEqual(h.round_trip(call(1, "read_file", {}), result)["result"], result)
        self.assertEqual([record["action"] for record in self.blocks()], ["would_block"])

    def test_without_the_limit_any_size_passes(self):
        h = Harness(Firewall(Policy.from_dict({"default": "allow"})))
        h.list_tools("read_file")
        result = text_result("q" * 2_000_000)
        self.assertEqual(h.round_trip(call(1, "read_file", {}), result)["result"], result)

    def test_the_setting_loads_and_is_described(self):
        policy = Policy.from_dict({"limits": {"max_result_bytes": 262144}})
        self.assertEqual(policy.max_result_bytes, 262144)
        self.assertIn("262144 bytes", policy.describe_rule(RESULT_BYTES_LIMIT))
        for bad in (0, -5, True, 2.5, "1000", 2 ** 31):
            with self.subTest(bad=bad), self.assertRaises(PolicyError):
                Policy.from_dict({"limits": {"max_result_bytes": bad}})
        self.assertEqual(classify(RESULT_BYTES_LIMIT).kind, "result_limit")
        self.assertIn("Ask the tool for less", fix_hint(RESULT_BYTES_LIMIT))


class ResultBudget(unittest.TestCase):
    """limits.max_result_bytes_per_session (0.44): the results of one run of the proxy, in all."""

    def setUp(self):
        folder = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, folder, True)
        self.audit = folder / "audit.jsonl"

    def harness(self, limits, monitor=False):
        policy = Policy.from_dict({"default": "allow", "limits": limits})
        h = Harness(Firewall(policy, monitor=monitor, audit_path=self.audit))
        h.list_tools("read_file")
        return h

    def blocks(self):
        lines = self.audit.read_text(encoding="utf-8").splitlines()
        return [record for record in map(json.loads, lines) if record["action"] in ("block", "would_block")]

    def test_results_are_given_until_the_budget_and_then_withheld(self):
        result = text_result("a" * 100)
        h = self.harness({"max_result_bytes_per_session": 2 * size_of(result) + size_of(text_result("b"))})
        for msg_id in (1, 2):
            self.assertEqual(h.round_trip(call(msg_id, "read_file", {}), result)["result"], result)
        withheld = h.round_trip(call(3, "read_file", {}), result)
        self.assertTrue(withheld["result"]["isError"])
        self.assertIn("reached the size the policy allows", withheld["result"]["content"][0]["text"])
        # A withheld result is not counted: a small one still fits.
        small = text_result("b")
        self.assertEqual(h.round_trip(call(4, "read_file", {}), small)["result"], small)
        (record,) = self.blocks()
        self.assertEqual(record["rule"], RESULT_SESSION_BYTES_LIMIT)
        self.assertIn("this run of the proxy", record["reason"])

    def test_resources_and_prompts_count_and_lists_do_not(self):
        h = self.harness({"max_result_bytes_per_session": 150})
        tools = {"tools": [{"name": f"t{i}", "description": "x" * 50, "inputSchema": {"type": "object"}}
                           for i in range(5)]}
        self.assertEqual(len(h.round_trip(request(1, "tools/list"), tools)["result"]["tools"]), 5)
        resource = {"contents": [{"uri": "file:///a", "text": "c" * 60}]}
        self.assertIn("contents", h.round_trip(request(2, "resources/read", {"uri": "file:///a"}), resource)["result"])
        prompt = {"messages": [{"role": "user", "content": {"type": "text", "text": "d" * 60}}]}
        refused = h.round_trip(request(3, "prompts/get", {"name": "p"}), prompt)
        self.assertNotIn("d" * 60, json.dumps(refused))
        self.assertEqual([record["rule"] for record in self.blocks()], [RESULT_SESSION_BYTES_LIMIT])

    def test_monitor_mode_lets_it_through_and_records_it(self):
        result = text_result("a" * 100)
        h = self.harness({"max_result_bytes_per_session": size_of(result)}, monitor=True)
        for msg_id in (1, 2):
            self.assertEqual(h.round_trip(call(msg_id, "read_file", {}), result)["result"], result)
        self.assertEqual([(r["action"], r["rule"]) for r in self.blocks()],
                         [("would_block", RESULT_SESSION_BYTES_LIMIT)])

    def test_the_two_limits_together_and_the_setting(self):
        h = self.harness({"max_result_bytes": 50, "max_result_bytes_per_session": 10_000})
        self.assertTrue(h.round_trip(call(1, "read_file", {}), text_result("a" * 100))["result"]["isError"])
        self.assertEqual([record["rule"] for record in self.blocks()], [RESULT_BYTES_LIMIT])
        for bad in (0, -1, 1.5, "1", True, 1024 ** 4 + 1):
            with self.subTest(bad=bad), self.assertRaises(PolicyError):
                Policy.from_dict({"limits": {"max_result_bytes_per_session": bad}})
        policy = Policy.from_dict({"limits": {"max_result_bytes_per_session": 4096}})
        self.assertIn("4096 bytes", policy.describe_rule(RESULT_SESSION_BYTES_LIMIT))
        self.assertEqual(classify(RESULT_SESSION_BYTES_LIMIT).kind, "result_budget")
        self.assertIn("Start a new session", fix_hint(RESULT_SESSION_BYTES_LIMIT))


if __name__ == "__main__":
    unittest.main()
