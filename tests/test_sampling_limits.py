"""Tests for the limits on what a server's sampling requests may ask of the client's model (0.22).

* limits.max_sampling_tokens: a request whose maxTokens is above it, or not a whole number, is refused.
* limits.max_sampling_requests_per_session: past that many requests passed on, the server's next are refused.
* protocol.capability: a sampling request in a session whose client did not declare sampling is refused.
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from test_proxy import Harness, call, initialize, reply, request
from agent_sentinel import Firewall, Policy, PolicyError
from agent_sentinel.fix_hints import classify, fix_hint
from agent_sentinel.policy import RULE_UNDECLARED_CAPABILITY, SAMPLING_REQUESTS_LIMIT, SAMPLING_TOKENS_LIMIT

MODERN_META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
               "io.modelcontextprotocol/clientCapabilities": {"sampling": {}}}
SERVER_INFO = {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "s", "version": "1"}}


def sampling(msg_id, max_tokens=100):
    params = {"messages": [{"role": "user", "content": {"type": "text", "text": "Summarise."}}]}
    if max_tokens != "absent":
        params["maxTokens"] = max_tokens
    message = {"jsonrpc": "2.0", "method": "sampling/createMessage", "params": params}
    if msg_id is not None:
        message["id"] = msg_id
    return message


def blocks(path):
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return [record["rule"] for record in map(json.loads, lines) if record["action"] in ("block", "would_block")]


class SamplingLimits(unittest.TestCase):
    def setUp(self):
        folder = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, folder, True)
        self.audit = folder / "audit.jsonl"

    def harness(self, limits, capabilities=None, monitor=False):
        policy = Policy.from_dict({"default": "allow", "limits": limits})
        h = Harness(Firewall(policy, monitor=monitor, audit_path=self.audit))
        h.round_trip(initialize(0, capabilities={"sampling": {}} if capabilities is None else capabilities),
                     SERVER_INFO)
        return h

    def refused(self, h, message):
        h.from_server(message)
        if h.sent_to_client():
            return False
        (answer,) = h.sent_to_server()
        self.assertIn("error", answer)
        return True

    def test_a_request_for_more_tokens_than_the_limit_is_refused(self):
        h = self.harness({"max_sampling_tokens": 1000})
        self.assertFalse(self.refused(h, sampling("a", 1000)))
        for number, asked in enumerate((1001, 10**9, "absent", "500", 2.5, True, None)):
            with self.subTest(asked=asked):
                self.assertTrue(self.refused(h, sampling(f"b{number}", asked)))
        self.assertEqual(set(blocks(self.audit)), {SAMPLING_TOKENS_LIMIT})

    def test_past_the_session_limit_every_request_is_refused(self):
        h = self.harness({"max_sampling_requests_per_session": 2})
        self.assertFalse(self.refused(h, sampling("a")))
        self.assertFalse(self.refused(h, sampling("b")))
        self.assertTrue(self.refused(h, sampling("c")))
        self.assertTrue(self.refused(h, sampling("d")))
        self.assertEqual(blocks(self.audit), [SAMPLING_REQUESTS_LIMIT] * 2)

    def test_a_request_refused_for_its_tokens_does_not_count(self):
        h = self.harness({"max_sampling_tokens": 10, "max_sampling_requests_per_session": 1})
        self.assertTrue(self.refused(h, sampling("a", 11)))
        self.assertFalse(self.refused(h, sampling("b", 10)))
        self.assertTrue(self.refused(h, sampling("c", 10)))

    def test_without_limits_any_number_of_tokens_and_requests_pass(self):
        h = self.harness({})
        for number in range(5):
            self.assertFalse(self.refused(h, sampling(f"a{number}", 10**8)))

    def test_monitor_mode_passes_them_on_and_records_them(self):
        h = self.harness({"max_sampling_tokens": 10, "max_sampling_requests_per_session": 1}, monitor=True)
        for number in range(3):
            self.assertFalse(self.refused(h, sampling(f"a{number}", 11)))
        self.assertEqual(set(blocks(self.audit)), {SAMPLING_TOKENS_LIMIT, SAMPLING_REQUESTS_LIMIT})

    def test_an_input_required_entry_meets_the_token_limit_too(self):
        h = Harness(Firewall(Policy.from_dict({"default": "allow", "limits": {"max_sampling_tokens": 10}})))
        h.list_tools("fetch_page")
        modern = dict(call(5, "fetch_page", {"url": "x"}))
        modern["params"] = dict(modern["params"], _meta=MODERN_META)
        h.from_client(modern)
        h.sent_to_server()
        entry = sampling(None, 11)
        del entry["jsonrpc"]
        h.from_server(reply(5, {"resultType": "input_required", "inputRequests": {"s": entry}}))
        (answer,) = h.sent_to_client()
        self.assertTrue(answer["result"]["isError"])

    def test_the_limits_load_and_are_described(self):
        policy = Policy.from_dict({"limits": {"max_sampling_tokens": 4096, "max_sampling_requests_per_session": 20}})
        self.assertEqual((policy.max_sampling_tokens, policy.max_sampling_requests_per_session), (4096, 20))
        self.assertIn("4096 tokens", policy.describe_rule(SAMPLING_TOKENS_LIMIT))
        self.assertIn("20 sampling", policy.describe_rule(SAMPLING_REQUESTS_LIMIT))
        for bad in (0, -1, True, 1.5, "10", 10**8):
            with self.subTest(bad=bad), self.assertRaises(PolicyError):
                Policy.from_dict({"limits": {"max_sampling_tokens": bad}})
        with self.assertRaises(PolicyError):
            Policy(max_sampling_requests_per_session=0)
        for rule in (SAMPLING_TOKENS_LIMIT, SAMPLING_REQUESTS_LIMIT):
            self.assertEqual(classify(rule).kind, "sampling_limit")
            self.assertIn("tokens are yours", fix_hint(rule))


class UndeclaredSampling(unittest.TestCase):
    def setUp(self):
        folder = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, folder, True)
        self.audit = folder / "audit.jsonl"

    def harness(self, capabilities, monitor=False):
        h = Harness(Firewall(Policy.from_dict({"default": "allow"}), monitor=monitor, audit_path=self.audit))
        h.round_trip(initialize(0, capabilities=capabilities), SERVER_INFO)
        return h

    def test_a_client_that_did_not_offer_sampling_is_not_asked(self):
        for capabilities in ({}, {"roots": {}}, {"sampling": True}):
            with self.subTest(capabilities=capabilities):
                h = self.harness(capabilities)
                h.from_server(sampling("a"))
                self.assertEqual(h.sent_to_client(), [])
                (answer,) = h.sent_to_server()
                self.assertEqual(answer["id"], "a")
                self.assertIn("error", answer)
        self.assertEqual(set(blocks(self.audit)), {RULE_UNDECLARED_CAPABILITY})
        self.assertTrue(fix_hint(RULE_UNDECLARED_CAPABILITY))

    def test_a_client_that_offered_it_is_asked(self):
        h = self.harness({"sampling": {}})
        h.from_server(sampling("a"))
        (forwarded,) = h.sent_to_client()
        self.assertEqual(forwarded["method"], "sampling/createMessage")

    def test_before_initialize_nothing_is_known_so_nothing_is_refused_for_it(self):
        h = Harness(Firewall(Policy.from_dict({"default": "allow"}), audit_path=self.audit))
        h.from_server(sampling("a"))
        self.assertEqual(len(h.sent_to_client()), 1)

    def test_monitor_mode_passes_it_on(self):
        h = self.harness({}, monitor=True)
        h.from_server(sampling("a"))
        self.assertEqual(len(h.sent_to_client()), 1)
        self.assertEqual(blocks(self.audit), [RULE_UNDECLARED_CAPABILITY])


if __name__ == "__main__":
    unittest.main()
