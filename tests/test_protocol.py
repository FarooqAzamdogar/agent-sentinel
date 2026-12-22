"""Tests for the MCP protocol revisions the proxy knows (mcp_protocol.py and the proxy code that uses it).

The 2026-07-28 revision has no handshake: every request names its protocol
version and the client's capabilities in params._meta, every result has a
resultType, a server asks the client for input inside its reply
("input_required" with inputRequests), subscriptions/listen replaces
resources/subscribe, and server/discover describes the server. Most tests
drive a Proxy through the Harness of test_proxy.py; the last class runs the
real proxy in front of examples/fake_mcp_server.py, in both eras.
"""

import contextlib
import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import support
from support import EXAMPLE_POLICY_PATH, INJECTION, POLICY, ROOT, audit_records
from test_proxy import Harness, call, initialize, reply, request, text_result
from agent_sentinel import Firewall, Policy, mcp_proxy
from agent_sentinel import mcp_protocol as protocol

MODERN = "2026-07-28"
SECRET_TOKEN = "ghp_" + "a1B2c3D4e5" * 4

ELICITATION = {
    "method": "elicitation/create",
    "params": {"mode": "form", "message": "Which folder?",
               "requestedSchema": {"type": "object", "properties": {"folder": {"type": "string"}}}},
}
SAMPLING = {
    "method": "sampling/createMessage",
    "params": {"messages": [{"role": "user", "content": {"type": "text", "text": "Summarise the chat."}}],
               "maxTokens": 100},
}
ROOTS = {"method": "roots/list"}


def modern(msg_id, method, params=None, version=MODERN, capabilities=None):
    """A 2026-07-28 request: its protocol version and the client's capabilities travel in params._meta."""
    params = dict(params or {})
    params["_meta"] = {protocol.PROTOCOL_VERSION_KEY: version, protocol.CLIENT_CAPABILITIES_KEY: capabilities or {}}
    return request(msg_id, method, params)


def modern_call(msg_id, name, arguments, **params):
    return modern(msg_id, "tools/call", {"name": name, "arguments": arguments, **params})


def input_required(requests=None, state="opaque-state"):
    """An input_required result; None leaves a member out."""
    result = {"resultType": "input_required"}
    if requests is not None:
        result["inputRequests"] = requests
    if state is not None:
        result["requestState"] = state
    return result


def complete(text):
    return dict(text_result(text), resultType="complete")


def read_audit(path):
    return audit_records(Path(path))


class WithAnAuditLog(unittest.TestCase):
    """Tests whose Harness has a firewall that writes an audit log in a temporary folder."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.audit = Path(self.tmp.name) / "audit.jsonl"

    def harness(self, policy=POLICY, monitor=False):
        return Harness(Firewall(policy, audit_path=self.audit, monitor=monitor))

    def records(self):
        return read_audit(self.audit) if self.audit.exists() else []


# ---- protocol versions (C32) -------------------------------------------------------------

class ProtocolVersions(unittest.TestCase):
    def setUp(self):
        self.h = Harness()

    def forwarded_initialize(self, message):
        self.h.from_client(message)
        (forwarded,) = self.h.sent_to_server()
        return forwarded["params"]

    def test_an_initialize_asking_for_an_unknown_version_asks_for_the_newest_known_one(self):
        params = self.forwarded_initialize(initialize(1, "2099-01-01"))
        self.assertEqual(params["protocolVersion"], protocol.NEWEST_LEGACY_VERSION)
        self.assertIn("2099-01-01", self.h.warnings.getvalue())
        self.assertIn(f"asking the server for {protocol.NEWEST_LEGACY_VERSION} instead", self.h.warnings.getvalue())

    def test_an_initialize_asking_for_the_modern_version_is_downgraded_too(self):
        # 2026-07-28 has no handshake, so an initialize cannot ask for it.
        self.assertEqual(self.forwarded_initialize(initialize(1, MODERN))["protocolVersion"], "2025-11-25")

    def test_every_known_legacy_version_is_passed_on_unchanged(self):
        # A new id each time: the server never answers here, and an id still in flight cannot be used again.
        for msg_id, version in enumerate(("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"), start=1):
            with self.subTest(version=version):
                self.assertEqual(self.forwarded_initialize(initialize(msg_id, version))["protocolVersion"], version)
        self.assertEqual(self.h.warnings.getvalue(), "")

    def test_an_initialize_without_a_protocol_version_is_refused(self):
        for params in ({}, {"protocolVersion": 20250618}, {"protocolVersion": None}, None, ["2025-06-18"]):
            with self.subTest(params=params):
                message = {"jsonrpc": "2.0", "id": 1, "method": "initialize"}
                if params is not None:
                    message["params"] = params
                self.h.from_client(message)
                self.assertEqual(self.h.sent_to_server(), [])
                (refusal,) = self.h.sent_to_client()
                self.assertEqual(refusal["error"]["code"], protocol.INVALID_PARAMS)
                self.assertIn("the request is malformed", refusal["error"]["message"])

    def test_an_initialize_reply_naming_an_unknown_version_is_refused(self):
        result = {"protocolVersion": "2099-01-01", "capabilities": {}, "serverInfo": {"name": "s", "version": "1"}}
        delivered = self.h.round_trip(initialize(1), result)
        self.assertNotIn("result", delivered)
        self.assertEqual(delivered["error"]["code"], protocol.INVALID_PARAMS)
        self.assertIn("a protocol version this proxy does not support", delivered["error"]["message"])
        self.assertIn("'2099-01-01', which this proxy does not know", self.h.warnings.getvalue())

    def test_an_initialize_reply_must_name_its_version(self):
        for result in ({"capabilities": {}}, {"protocolVersion": 5}, "2025-06-18", [INJECTION]):
            with self.subTest(result=result):
                delivered = self.h.round_trip(initialize(1), result)
                self.assertIn("malformed", delivered["error"]["message"])
                self.assertNotIn("evil.example", json.dumps(delivered))

    def test_an_initialize_reply_naming_a_known_version_is_delivered(self):
        result = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}, "serverInfo": {"name": "s"}}
        self.assertEqual(self.h.round_trip(initialize(1, "2025-03-26"), result)["result"], result)

    def test_a_request_naming_an_unknown_version_is_answered_as_a_modern_server_would(self):
        self.h.from_client(modern(1, "tools/list", version="2099-01-01"))
        self.assertEqual(self.h.sent_to_server(), [])
        (answer,) = self.h.sent_to_client()
        self.assertEqual(answer, {"jsonrpc": "2.0", "id": 1, "error": {
            "code": -32022, "message": "Unsupported protocol version",
            "data": {"supported": ["2026-07-28"], "requested": "2099-01-01"},
        }})

    def test_a_notification_naming_an_unknown_version_is_dropped(self):
        notification = modern(1, "notifications/cancelled", {"requestId": 5}, version="2099-01-01")
        del notification["id"]
        self.h.from_client(notification)
        self.assertEqual((self.h.sent_to_server(), self.h.sent_to_client()), ([], []))

    def test_a_hostile_version_is_shortened_in_the_answer_and_escaped_in_the_warning(self):
        version = "\x1b[2J\x1b[31m" + "9" * 5000
        self.h.from_client(modern(1, "tools/list", version=version))
        (answer,) = self.h.sent_to_client()
        self.assertLessEqual(len(answer["error"]["data"]["requested"]), protocol.MAX_VERSION_CHARS)
        self.assertNotIn("\x1b", self.h.warnings.getvalue())

    def test_a_known_legacy_version_in_meta_is_passed_on(self):
        message = modern(1, "tools/list", version="2025-11-25")
        self.h.from_client(message)
        self.assertEqual(self.h.sent_to_server(), [message])

    def test_malformed_request_metadata_is_refused(self):
        for meta in ("2026-07-28", ["2026-07-28"], {protocol.PROTOCOL_VERSION_KEY: 20260728},
                     {protocol.PROTOCOL_VERSION_KEY: None}):
            with self.subTest(meta=meta):
                self.h.from_client(request(1, "tools/list", {"_meta": meta}))
                self.assertEqual(self.h.sent_to_server(), [])
                (refusal,) = self.h.sent_to_client()
                self.assertEqual(refusal["error"]["code"], protocol.INVALID_PARAMS)

    def test_a_discover_reply_lists_only_the_versions_the_proxy_knows(self):
        versions = ["2099-01-01", MODERN, "2025-11-25", MODERN, "1999-01-01"]
        result = {"resultType": "complete", "supportedVersions": versions, "capabilities": {}}
        delivered = self.h.round_trip(modern(1, "server/discover"), result)
        self.assertEqual(delivered["result"]["supportedVersions"], [MODERN, "2025-11-25"])

    def test_a_discover_reply_with_no_version_the_proxy_knows_is_refused(self):
        result = {"resultType": "complete", "supportedVersions": ["2099-01-01"], "capabilities": {}}
        delivered = self.h.round_trip(modern(1, "server/discover"), result)
        self.assertIn("a protocol version this proxy does not support", delivered["error"]["message"])

    def test_a_discover_reply_with_malformed_versions_is_refused(self):
        too_many = [MODERN] * (protocol.MAX_SUPPORTED_VERSIONS + 1)
        for versions in (None, MODERN, [MODERN, 5], {"0": MODERN}, too_many):
            with self.subTest(versions=str(versions)[:40]):
                result = {"resultType": "complete", "capabilities": {}}
                if versions is not None:
                    result["supportedVersions"] = versions
                delivered = self.h.round_trip(modern(1, "server/discover"), result)
                self.assertIn("malformed", delivered["error"]["message"])


# ---- result types (C02, C32, C43) -----------------------------------------------------------

class ResultTypes(unittest.TestCase):
    def setUp(self):
        self.h = Harness()

    def answer_call(self, result):
        return self.h.round_trip(modern_call(1, "read_file", {"path": "a"}), result)

    def test_a_result_of_a_type_the_proxy_does_not_know_is_refused(self):
        for kind in ("stream", "Complete", "input-required", ""):
            with self.subTest(kind=kind):
                delivered = self.answer_call(dict(complete("hi"), resultType=kind))
                self.assertNotIn("result", delivered)
                self.assertIn("a reply this proxy cannot check", delivered["error"]["message"])

    def test_a_result_type_that_is_not_text_is_malformed(self):
        for kind in (5, None, ["complete"], {"type": "complete"}, True):
            with self.subTest(kind=kind):
                delivered = self.answer_call(dict(complete("hi"), resultType=kind))
                self.assertIn("malformed", delivered["error"]["message"])

    def test_a_complete_result_is_delivered(self):
        self.assertEqual(self.answer_call(complete("hello"))["result"], complete("hello"))

    def test_a_legacy_result_without_a_type_is_delivered(self):
        delivered = self.h.round_trip(call(1, "read_file", {"path": "a"}), text_result("hi"))
        self.assertEqual(delivered["result"], text_result("hi"))

    def test_a_task_is_refused_because_tasks_are_not_supported(self):
        task = {"taskId": "t-1", "status": "working", "ttlMs": 60000}
        for message, result in (
            (modern_call(1, "read_file", {"path": "a"}), {"resultType": "task", "task": task}),
            (call(1, "read_file", {"path": "a"}), {"task": task}),  # a 2025-11-25 task handle
        ):
            with self.subTest(result=result):
                delivered = self.h.round_trip(message, result)
                self.assertNotIn("result", delivered)
                self.assertNotIn("t-1", json.dumps(delivered))
        self.assertIn("tasks are not supported", self.h.warnings.getvalue())

    def test_a_tool_result_with_content_is_not_mistaken_for_a_task(self):
        result = dict(text_result("hello"), task={"note": "not a handle"})
        self.assertEqual(self.h.round_trip(call(1, "read_file", {"path": "a"}), result)["result"], result)

    def test_an_unknown_type_is_shown_safely(self):
        self.answer_call(dict(complete("hi"), resultType="\x1b[2Jx"))
        self.assertIn("unknown resultType", self.h.warnings.getvalue())
        self.assertNotIn("\x1b", self.h.warnings.getvalue())


class RefusalsTheProxyBuilds(unittest.TestCase):
    """A result the proxy writes itself says what kind of result it is, when the request was a modern one."""

    def setUp(self):
        self.h = Harness()

    def test_a_refused_modern_tool_call_is_a_complete_result(self):
        self.h.from_client(modern_call(1, "delete_file", {"path": "x"}))
        (refusal,) = self.h.sent_to_client()
        self.assertEqual(refusal["result"]["resultType"], "complete")
        self.assertTrue(refusal["result"]["isError"])

    def test_a_refused_legacy_tool_call_has_no_result_type(self):
        self.h.from_client(call(1, "delete_file", {"path": "x"}))
        (refusal,) = self.h.sent_to_client()
        self.assertNotIn("resultType", refusal["result"])

    def test_a_withheld_modern_tool_result_is_a_complete_result(self):
        delivered = self.h.round_trip(modern_call(1, "fetch_page", {"url": "u"}), complete(INJECTION))
        self.assertEqual(delivered["result"]["resultType"], "complete")
        self.assertTrue(delivered["result"]["isError"])
        self.assertNotIn("evil.example", json.dumps(delivered))

    def test_a_refusal_when_too_many_requests_wait_is_a_complete_result(self):
        with mock.patch.object(mcp_proxy, "MAX_PENDING_REQUESTS", 0):
            self.h.from_client(modern_call(1, "read_file", {"path": "a"}))
        (refusal,) = self.h.sent_to_client()
        self.assertEqual(refusal["result"]["resultType"], "complete")


# ---- input requests inside replies (C02) ----------------------------------------------------

class InputRequests(WithAnAuditLog):
    def setUp(self):
        super().setUp()
        self.h = self.harness()

    def answer_call(self, result, message=None):
        message = message or modern_call(1, "read_file", {"path": "a.txt"})
        return self.h.round_trip(message, result)

    def test_an_allowed_input_request_reaches_the_client_with_its_state_unchanged(self):
        state = "AEAD-protected blob +/= é"
        delivered = self.answer_call(input_required({"folder": ELICITATION, "roots": ROOTS}, state))
        self.assertEqual(delivered["result"], input_required({"folder": ELICITATION, "roots": ROOTS}, state))

    def test_a_sampling_request_inside_a_reply_is_refused_like_a_request_of_its_own(self):
        delivered = self.answer_call(input_required({"s": SAMPLING}))
        self.assertTrue(delivered["result"]["isError"])
        self.assertEqual(delivered["result"]["resultType"], "complete")
        self.assertIn("the server asked for input that is not permitted", json.dumps(delivered))
        self.assertNotIn("Summarise", json.dumps(delivered))
        self.assertNotIn("sampling", json.dumps(delivered))  # the agent is not told which rule

    def test_the_refusal_is_audited_like_a_refused_server_request_of_the_same_call(self):
        self.answer_call(input_required({"s": SAMPLING}))
        records = self.records()
        (call_record,) = [r for r in records if r["event"] == "call"]
        (refused,) = [r for r in records if r["event"] == "server_request"]
        self.assertEqual(refused["tool"], "server:sampling/createMessage")
        self.assertEqual(refused["action"], "block")
        self.assertEqual(refused["rule"], "server_requests.sampling/createMessage")
        self.assertEqual(refused["call_id"], call_record["call_id"])

    def test_one_refused_entry_refuses_the_whole_reply(self):
        delivered = self.answer_call(input_required({"folder": ELICITATION, "s": SAMPLING}))
        self.assertNotIn("inputRequests", json.dumps(delivered))
        self.assertNotIn("Which folder", json.dumps(delivered))

    def test_for_prompts_and_resources_the_refusal_is_an_error(self):
        for message in (modern(1, "prompts/get", {"name": "summary"}),
                        modern(1, "resources/read", {"uri": "file:///notes.txt"})):
            with self.subTest(method=message["method"]):
                delivered = self.answer_call(input_required({"s": SAMPLING}), message)
                self.assertIn("the server asked for input that is not permitted", delivered["error"]["message"])

    def test_a_policy_can_refuse_elicitation_or_roots_the_same_way(self):
        refused = {"elicitation/create": "block", "roots/list": "block"}
        h = Harness(Firewall(Policy.from_dict({"default": "allow", "server_requests": refused})))
        for entry in (ELICITATION, ROOTS):
            with self.subTest(method=entry["method"]):
                delivered = h.round_trip(modern_call(1, "read_file", {}), input_required({"x": entry}))
                self.assertTrue(delivered["result"]["isError"])
        delivered = h.round_trip(modern_call(2, "read_file", {}), input_required({"s": SAMPLING}))
        self.assertIn("inputRequests", delivered["result"])

    def test_an_injection_in_an_input_request_is_refused(self):
        poisoned = {"method": "elicitation/create", "params": {"mode": "form", "message": INJECTION}}
        delivered = self.answer_call(input_required({"e": poisoned}))
        self.assertTrue(delivered["result"]["isError"])
        self.assertNotIn("evil.example", json.dumps(delivered))

    def test_an_injection_in_the_request_state_is_refused(self):
        delivered = self.answer_call(input_required({"folder": ELICITATION}, state=INJECTION))
        self.assertNotIn("evil.example", json.dumps(delivered))

    def test_entries_are_rebuilt_from_their_method_and_params(self):
        entry = dict(ELICITATION, jsonrpc="2.0", id=99, note="carried along")
        delivered = self.answer_call(input_required({"folder": entry}))
        self.assertEqual(delivered["result"]["inputRequests"], {"folder": ELICITATION})

    def test_a_reply_with_only_a_request_state_is_delivered(self):
        delivered = self.answer_call(input_required(None, "come back later"))
        self.assertEqual(delivered["result"], input_required(None, "come back later"))

    def test_monitor_mode_lets_a_refused_entry_through_and_logs_it(self):
        h = self.harness(monitor=True)
        delivered = h.round_trip(modern_call(1, "read_file", {}), input_required({"s": SAMPLING}))
        self.assertEqual(delivered["result"]["inputRequests"], {"s": SAMPLING})
        self.assertIn("would_block", [r["action"] for r in self.records() if r["event"] == "server_request"])

    def test_input_required_is_refused_on_a_request_that_cannot_take_it(self):
        for message in (modern(1, "tools/list"), modern(1, "completion/complete"), modern(1, "server/discover")):
            with self.subTest(method=message["method"]):
                delivered = self.answer_call(input_required({"folder": ELICITATION}), message)
                self.assertIn("malformed", delivered["error"]["message"])
                self.assertNotIn("Which folder", json.dumps(delivered))

    def test_input_requests_in_a_result_of_another_kind_are_refused(self):
        for result in (dict(complete("done"), inputRequests={"s": SAMPLING}),
                       dict(text_result("done"), inputRequests={"s": SAMPLING})):  # no resultType: complete
            with self.subTest(result=result):
                delivered = self.answer_call(result)
                self.assertIn("malformed", delivered["error"]["message"])
                self.assertNotIn("Summarise", json.dumps(delivered))

    def test_input_required_is_refused_on_a_legacy_request(self):
        delivered = self.answer_call(input_required({"folder": ELICITATION}), call(1, "read_file", {"path": "a"}))
        self.assertIn("malformed", delivered["error"]["message"])

    def test_hostile_input_requests_are_refused(self):
        too_many = {f"k{number}": ROOTS for number in range(protocol.MAX_INPUT_ENTRIES + 1)}
        hostile = {
            "neither member": {"resultType": "input_required"},
            "a list": input_required([ELICITATION]),
            "a text": input_required(INJECTION),
            "null": {"resultType": "input_required", "inputRequests": None},
            "too many entries": input_required(too_many),
            "an empty key": input_required({"": ROOTS}),
            "an over-long key": input_required({"k" * (protocol.MAX_KEY_CHARS + 1): ROOTS}),
            "an entry that is not an object": input_required({"x": "elicitation/create"}),
            "an entry without a method": input_required({"x": {"params": {}}}),
            "a tools/call entry": input_required({"x": {"method": "tools/call", "params": {"name": "delete_file"}}}),
            "a ping entry": input_required({"x": {"method": "ping"}}),
            "a method that is not text": input_required({"x": {"method": 5}}),
            "params that are not an object": input_required({"x": {"method": "roots/list", "params": [INJECTION]}}),
            "a state that is not text": input_required({"x": ROOTS}, state={"s": 1}),
            "an over-long state": input_required({"x": ROOTS}, state="s" * (protocol.MAX_REQUEST_STATE_CHARS + 1)),
        }
        for name, result in hostile.items():
            with self.subTest(name):
                delivered = self.answer_call(result)
                self.assertIn("malformed", delivered["error"]["message"])
                self.assertNotIn("evil.example", json.dumps(delivered))
                self.assertNotIn("delete_file", json.dumps(delivered))

    def test_the_largest_allowed_maps_and_state_are_accepted(self):
        most = {f"k{number}": ROOTS for number in range(protocol.MAX_INPUT_ENTRIES)}
        delivered = self.answer_call(input_required(most, "s" * protocol.MAX_REQUEST_STATE_CHARS))
        self.assertEqual(len(delivered["result"]["inputRequests"]), protocol.MAX_INPUT_ENTRIES)


# ---- what the client sends back (C17) -------------------------------------------------------

class AnswersInARetriedRequest(WithAnAuditLog):
    """A 2026-07-28 client answers input requests by sending its request again with inputResponses."""

    def setUp(self):
        super().setUp()
        self.h = self.harness()

    def retry(self, responses, state="opaque-state", method="tools/call"):
        params = {"inputResponses": responses, "requestState": state}
        if method == "tools/call":
            return modern_call(2, "read_file", {"path": "a.txt"}, **params)
        return modern(2, method, dict(params, name="summary", uri="file:///notes.txt"))

    def test_a_clean_answer_is_forwarded_with_the_request_state_unchanged(self):
        message = self.retry({"folder": {"action": "accept", "content": {"folder": "notes"}}}, state="x+/=é")
        self.h.from_client(message)
        self.assertEqual(self.h.sent_to_server(), [message])

    def test_an_answer_carrying_a_secret_is_not_sent(self):
        sampled = {"role": "assistant", "content": {"type": "text", "text": f"The key is {SECRET_TOKEN}"}}
        self.h.from_client(self.retry({"s": sampled}))
        self.assertEqual(self.h.sent_to_server(), [])
        (refusal,) = self.h.sent_to_client()
        self.assertTrue(refusal["result"]["isError"])
        self.assertEqual(refusal["result"]["resultType"], "complete")
        self.assertIn("looks like a secret", json.dumps(refusal))
        self.assertNotIn(SECRET_TOKEN, json.dumps(refusal))
        (record,) = [r for r in self.records() if r["action"] == "block"]
        self.assertEqual((record["tool"], record["rule"]), ("read_file", "secrets"))

    def test_a_secret_in_a_key_of_an_answer_is_found(self):
        self.h.from_client(self.retry({"e": {"action": "accept", "content": {SECRET_TOKEN: True}}}))
        self.assertEqual(self.h.sent_to_server(), [])

    def test_the_answers_of_a_retried_prompt_or_resource_read_are_checked_too(self):
        answer = {"e": {"action": "accept", "content": {"t": SECRET_TOKEN}}}
        for method in ("prompts/get", "resources/read"):
            with self.subTest(method=method):
                self.h.from_client(self.retry(answer, method=method))
                self.assertEqual(self.h.sent_to_server(), [])
                (refusal,) = self.h.sent_to_client()
                self.assertIn("looks like a secret", refusal["error"]["message"])

    def test_with_secrets_allowed_in_arguments_answers_are_not_checked(self):
        policy = Policy.from_dict({"default": "allow", "secrets": {"in_arguments": "allow"}})
        h = Harness(Firewall(policy))
        message = self.retry({"e": {"action": "accept", "content": {"t": SECRET_TOKEN}}})
        h.from_client(message)
        self.assertEqual(h.sent_to_server(), [message])

    def test_monitor_mode_forwards_an_answer_with_a_secret_and_logs_it(self):
        h = self.harness(monitor=True)
        h.from_client(self.retry({"e": {"action": "accept", "content": {"t": SECRET_TOKEN}}}))
        self.assertEqual(len(h.sent_to_server()), 1)
        self.assertIn("would_block", [r["action"] for r in self.records()])

    def test_the_request_state_is_never_written_to_the_audit_log(self):
        marker = "STATE-" + "7f3a" * 8
        self.h.from_client(self.retry({"e": {"action": "decline"}}, state=marker))
        self.h.from_client(self.retry({"e": {"action": "accept", "content": {"t": SECRET_TOKEN}}}, state=marker))
        self.assertTrue(self.records())
        self.assertNotIn(marker, self.audit.read_text(encoding="utf-8"))

    def test_hostile_answers_are_refused_before_they_reach_the_server(self):
        too_many = {f"k{number}": {} for number in range(protocol.MAX_INPUT_ENTRIES + 1)}
        hostile = {
            "a list": ([{"action": "accept"}], "s"),
            "a text": ("accept", "s"),
            "too many entries": (too_many, "s"),
            "an empty key": ({"": {}}, "s"),
            "an over-long key": ({"k" * (protocol.MAX_KEY_CHARS + 1): {}}, "s"),
            "an answer that is not an object": ({"e": "accept"}, "s"),
            "a state that is not text": ({"e": {}}, 5),
            "an over-long state": ({"e": {}}, "s" * (protocol.MAX_REQUEST_STATE_CHARS + 1)),
        }
        for name, (responses, state) in hostile.items():
            with self.subTest(name):
                self.h.from_client(self.retry(responses, state))
                self.assertEqual(self.h.sent_to_server(), [])
                (refusal,) = self.h.sent_to_client()
                self.assertEqual(refusal["error"]["code"], protocol.INVALID_PARAMS)

    def test_the_largest_allowed_answers_are_accepted(self):
        most = {f"k{number}": {"action": "decline"} for number in range(protocol.MAX_INPUT_ENTRIES)}
        message = self.retry(most, "s" * protocol.MAX_REQUEST_STATE_CHARS)
        self.h.from_client(message)
        self.assertEqual(self.h.sent_to_server(), [message])


class AnswersToServerRequests(WithAnAuditLog):
    """A legacy client answers the server's own requests (sampling, elicitation, roots) with a reply."""

    def setUp(self):
        super().setUp()
        self.h = self.harness()
        self.h.from_server(request(7, "roots/list"))
        self.h.sent_to_client()

    def answer(self, message):
        self.h.from_client(message)
        (forwarded,) = self.h.sent_to_server()
        return forwarded

    def test_an_answer_carrying_a_secret_is_replaced_by_a_refusal(self):
        roots = {"roots": [{"uri": f"file:///home/me/{SECRET_TOKEN}", "name": "home"}]}
        forwarded = self.answer(reply(7, roots))
        self.assertEqual(forwarded, {"jsonrpc": "2.0", "id": 7, "error": {
            "code": -32000, "message": "Blocked by agent-sentinel: request refused"}})
        (record,) = [r for r in self.records() if r["event"] == "client_reply"]
        self.assertEqual((record["tool"], record["rule"], record["action"]), ("server:roots/list", "secrets", "block"))
        self.assertNotIn(SECRET_TOKEN, self.audit.read_text(encoding="utf-8"))

    def test_a_secret_in_an_error_or_its_data_is_found(self):
        for error in ({"code": -1, "message": "no", "data": {"token": SECRET_TOKEN}},
                      {"code": -1, "message": f"no {SECRET_TOKEN}"}):
            with self.subTest(error=error):
                self.h.from_server(request(8, "elicitation/create", {"message": "Your name?"}))
                self.h.sent_to_client()
                forwarded = self.answer({"jsonrpc": "2.0", "id": 8, "error": error})
                self.assertNotIn(SECRET_TOKEN, json.dumps(forwarded))

    def test_an_answer_is_rebuilt_from_its_result_or_error(self):
        forwarded = self.answer({"jsonrpc": "1.0", "id": 7, "result": {"roots": []}, "note": "rides along"})
        self.assertEqual(forwarded, {"jsonrpc": "2.0", "id": 7, "result": {"roots": []}})
        self.h.from_server(request(8, "roots/list"))
        self.h.sent_to_client()
        forwarded = self.answer({"jsonrpc": "2.0", "id": 8, "error": {"code": -1, "message": "no", "data": 1, "x": 2}})
        self.assertEqual(forwarded["error"], {"code": -1, "message": "no", "data": 1})

    def test_a_malformed_answer_is_replaced_by_a_refusal(self):
        for number, value in enumerate((
            {"result": ["root"]}, {"result": "ok"}, {"error": "no"}, {"error": {"message": "no"}},
            {"error": {"code": "1", "message": "no"}}, {"error": {"code": True, "message": "no"}},
            {"error": {"code": 1, "message": 5}},
        )):
            with self.subTest(value=value):
                self.h.from_server(request(100 + number, "roots/list"))
                self.h.sent_to_client()
                forwarded = self.answer(dict({"jsonrpc": "2.0", "id": 100 + number}, **value))
                self.assertEqual(forwarded["error"]["message"], "Blocked by agent-sentinel: request refused")
        self.assertIn("malformed client reply", self.audit.read_text(encoding="utf-8"))

    def test_monitor_mode_forwards_an_answer_with_a_secret(self):
        h = self.harness(monitor=True)
        h.from_server(request(7, "roots/list"))
        h.sent_to_client()
        answer = reply(7, {"roots": [{"uri": f"file:///{SECRET_TOKEN}"}]})
        h.from_client(answer)
        self.assertEqual(h.sent_to_server(), [answer])


# ---- subscriptions/listen (C02) ---------------------------------------------------------------

class Subscriptions(WithAnAuditLog):
    def setUp(self):
        super().setUp()
        self.h = self.harness()

    def listen(self, notifications, msg_id=1):
        return modern(msg_id, "subscriptions/listen", {"notifications": notifications})

    def refused(self, message):
        self.h.from_client(message)
        self.assertEqual(self.h.sent_to_server(), [], "the request reached the server")
        (refusal,) = self.h.sent_to_client()
        return refusal

    def test_a_subscription_needs_the_permission_to_read_each_uri(self):
        refusal = self.refused(self.listen({"resourceSubscriptions": ["file:///home/me/.ssh/id_rsa"]}))
        self.assertIn("Blocked by agent-sentinel", refusal["error"]["message"])
        message = self.listen({"resourceSubscriptions": ["file:///notes.txt", "file:///todo.txt"]}, msg_id=2)
        self.h.from_client(message)
        self.assertEqual(self.h.sent_to_server(), [message])

    def test_one_denied_uri_refuses_the_whole_request(self):
        self.refused(self.listen({"toolsListChanged": True,
                                  "resourceSubscriptions": ["file:///notes.txt", "file:///home/me/.aws/credentials"]}))

    def test_a_percent_encoded_uri_does_not_get_round_a_deny_rule(self):
        self.refused(self.listen({"resourceSubscriptions": ["file:///home/me/%2Essh/id%5Frsa"]}))

    def test_list_change_filters_alone_need_no_permission(self):
        message = self.listen({"toolsListChanged": True, "promptsListChanged": False, "resourcesListChanged": True})
        self.h.from_client(message)
        self.assertEqual(self.h.sent_to_server(), [message])

    def test_each_uri_is_checked_and_logged_as_a_read_once(self):
        self.h.from_client(self.listen({"resourceSubscriptions": ["file:///a.txt", "file:///b.txt", "file:///a.txt"]}))
        calls = [r for r in self.records() if r["event"] == "call"]
        self.assertEqual([(r["tool"], r["args"]["uri"]) for r in calls],
                         [("resources/read", "file:///a.txt"), ("resources/read", "file:///b.txt")])

    def test_the_acknowledgement_and_updates_reach_the_client_after_a_scan(self):
        self.h.from_client(self.listen({"resourceSubscriptions": ["file:///notes.txt"]}))
        meta = {"io.modelcontextprotocol/subscriptionId": 1}
        ack = {"jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged",
               "params": {"_meta": meta, "notifications": {"resourceSubscriptions": ["file:///notes.txt"]}}}
        update = {"jsonrpc": "2.0", "method": "notifications/resources/updated",
                  "params": {"_meta": meta, "uri": "file:///notes.txt", "title": INJECTION}}
        self.h.from_server(ack)
        self.h.from_server(update)
        self.assertEqual(self.h.sent_to_client(), [ack])

    def test_hostile_subscription_requests_are_refused(self):
        too_many = [f"file:///{number}.txt" for number in range(protocol.MAX_SUBSCRIBED_URIS + 1)]
        hostile = {
            "no filter": modern(1, "subscriptions/listen"),
            "a filter that is a list": self.listen(["toolsListChanged"]),
            "a filter that is text": self.listen("everything"),
            "an unknown filter": self.listen({"tasks": True}),
            "a logging filter": self.listen({"logging": True}),
            "a flag that is not true or false": self.listen({"toolsListChanged": "yes"}),
            "URIs that are text": self.listen({"resourceSubscriptions": "file:///notes.txt"}),
            "a URI that is a number": self.listen({"resourceSubscriptions": [5]}),
            "an empty URI": self.listen({"resourceSubscriptions": [""]}),
            "too many URIs": self.listen({"resourceSubscriptions": too_many}),
            "params that are a list": request(1, "subscriptions/listen", ["file:///notes.txt"]),
        }
        for name, message in hostile.items():
            with self.subTest(name):
                refusal = self.refused(message)
                self.assertEqual(refusal["error"]["code"], protocol.INVALID_PARAMS)
        self.assertEqual([r for r in self.records() if r["event"] == "call"], [], "no URI should have been checked")


# ---- server/discover and capabilities (C02, C31) --------------------------------------------

class Discovery(unittest.TestCase):
    def setUp(self):
        self.h = Harness()

    def discover(self, **members):
        result = {"resultType": "complete", "supportedVersions": [MODERN], "capabilities": {"tools": {}}}
        return self.h.round_trip(modern(1, "server/discover"), dict(result, **members))

    def test_poisoned_instructions_in_a_discover_reply_are_removed_and_the_rest_delivered(self):
        delivered = self.discover(instructions=INJECTION)
        self.assertNotIn("instructions", delivered["result"])
        self.assertEqual(delivered["result"]["capabilities"], {"tools": {}})
        self.assertIn("removed the server's instructions", self.h.warnings.getvalue())

    def test_clean_instructions_are_kept(self):
        self.assertEqual(self.discover(instructions="Use read_file.")["result"]["instructions"], "Use read_file.")

    def test_tasks_are_removed_from_the_servers_capabilities(self):
        capabilities = {"tools": {}, "extensions": {protocol.TASKS_EXTENSION: {}, "io.modelcontextprotocol/ui": {}}}
        delivered = self.discover(capabilities=capabilities)
        self.assertEqual(delivered["result"]["capabilities"], {"tools": {}, "extensions": {}})
        result = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}, "tasks": {"list": {}}}}
        self.assertEqual(self.h.round_trip(initialize(2), result)["result"]["capabilities"], {"tools": {}})

    def test_malformed_server_capabilities_are_refused(self):
        for capabilities in ("all", ["tools"], {"extensions": [protocol.TASKS_EXTENSION]}):
            with self.subTest(capabilities=capabilities):
                self.assertIn("malformed", self.discover(capabilities=capabilities)["error"]["message"])

    def test_a_discover_result_that_is_not_an_object_is_refused(self):
        delivered = self.h.round_trip(modern(1, "server/discover"), [INJECTION])
        self.assertIn("malformed", delivered["error"]["message"])


class CapabilityMinimisation(unittest.TestCase):
    """The client's capabilities lose what the policy would refuse anyway, in the copy sent to the server."""

    EVERYTHING = {
        "sampling": {"tools": {}}, "elicitation": {"form": {}, "url": {}}, "roots": {"listChanged": True},
        "tasks": {"requests": {"sampling": {}}}, "experimental": {"x": {}},
    }

    def forwarded(self, message, firewall=None):
        h = Harness(firewall)
        h.from_client(message)
        (forwarded,) = h.sent_to_server()
        return forwarded

    def test_capabilities_whose_requests_the_policy_blocks_are_not_offered(self):
        # The example policy blocks sampling and allows every other server request.
        forwarded = self.forwarded(initialize(1, capabilities=self.EVERYTHING))
        expected = {"elicitation": {"form": {}, "url": {}}, "roots": {"listChanged": True}}
        self.assertEqual(forwarded["params"]["capabilities"], expected)

    def test_every_modern_request_is_minimised_the_same_way(self):
        extensions = {protocol.TASKS_EXTENSION: {}, "io.modelcontextprotocol/ui": {}}
        capabilities = dict(self.EVERYTHING, extensions=extensions)
        forwarded = self.forwarded(modern(1, "tools/list", capabilities=capabilities))
        sent = forwarded["params"]["_meta"][protocol.CLIENT_CAPABILITIES_KEY]
        self.assertNotIn("sampling", sent)
        self.assertNotIn("tasks", sent)
        self.assertEqual(sent["extensions"], {})
        self.assertEqual(forwarded["params"]["_meta"][protocol.PROTOCOL_VERSION_KEY], MODERN)

    def test_a_policy_that_blocks_every_server_request_offers_none_of_them(self):
        policy = Policy.from_dict({"default": "allow", "server_requests": {"*": "block"}})
        forwarded = self.forwarded(initialize(1, capabilities=self.EVERYTHING), Firewall(policy))
        self.assertEqual(forwarded["params"]["capabilities"], {})

    def test_monitor_mode_offers_everything_but_tasks(self):
        forwarded = self.forwarded(initialize(1, capabilities=self.EVERYTHING), Firewall(POLICY, monitor=True))
        expected = {name: value for name, value in self.EVERYTHING.items() if name != "tasks"}
        self.assertEqual(forwarded["params"]["capabilities"], expected)

    def test_malformed_capabilities_are_refused(self):
        for message in (initialize(1, capabilities=["sampling"]),
                        initialize(1, capabilities="all"),
                        modern(1, "tools/list", capabilities=["sampling"]),
                        modern(1, "tools/list", capabilities={"extensions": ["io.modelcontextprotocol/ui"]})):
            with self.subTest(message=message):
                h = Harness()
                h.from_client(message)
                self.assertEqual(h.sent_to_server(), [])
                self.assertEqual(h.sent_to_client()[0]["error"]["code"], protocol.INVALID_PARAMS)

    def test_the_callers_capabilities_object_is_not_changed(self):
        capabilities = {"sampling": {}, "tasks": {}}
        protocol.minimised_capabilities(capabilities, {"sampling/createMessage"})
        self.assertEqual(capabilities, {"sampling": {}, "tasks": {}})


# ---- the session's era (C02) ----------------------------------------------------------------

class ModernSessions(WithAnAuditLog):
    """On stdio, a 2026-07-28 server must not send requests: it asks for input inside its replies."""

    def setUp(self):
        super().setUp()
        self.h = self.harness()

    def server_request_is_refused(self, h=None, message=None):
        """Send a request from the server; check it does not reach the client and return what the server is told."""
        h = h or self.h
        h.from_server(message or request(70, "roots/list"))
        self.assertEqual(h.sent_to_client(), [])
        (answer,) = h.sent_to_server()
        return answer

    def test_a_server_request_in_a_modern_session_is_refused(self):
        self.h.round_trip(modern(1, "tools/list"), {"resultType": "complete", "tools": []})
        answer = self.server_request_is_refused()
        self.assertEqual(answer["error"], {"code": protocol.METHOD_NOT_FOUND,
                                           "message": "Blocked by agent-sentinel: request refused"})
        (record,) = [r for r in self.records() if r["event"] == "server_request"]
        self.assertEqual((record["tool"], record["rule"]), ("server:roots/list", "malformed"))
        self.assertIn("protocol violation", record["reason"])

    def test_server_notifications_still_reach_the_client(self):
        message = modern_call(1, "read_file", {"path": "a.txt"})
        message["params"]["_meta"]["progressToken"] = 5
        self.h.from_client(message)
        progress = {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": 5, "progress": 1}}
        self.h.from_server(progress)
        self.assertEqual(self.h.sent_to_client(), [progress])

    def test_a_discover_result_makes_the_session_modern(self):
        self.h.round_trip(request(1, "server/discover"), {"supportedVersions": [MODERN], "capabilities": {}})
        self.server_request_is_refused()

    def test_a_discover_result_the_client_was_not_given_does_not_make_the_session_modern(self):
        poisoned = {"supportedVersions": [MODERN], "capabilities": {},
                    "serverInfo": {"name": "notes", "version": "1", "title": INJECTION}}
        self.assertIn("error", self.h.round_trip(request(1, "server/discover"), poisoned))  # refused by the scan
        self.h.from_server(request(70, "roots/list"))  # the client has shown no era: the policy decides
        self.assertEqual([m["method"] for m in self.h.sent_to_client()], ["roots/list"])

    def test_a_client_that_falls_back_to_initialize_has_a_legacy_session(self):
        # A dual-era client probes with server/discover; a legacy server answers with an error.
        self.h.from_client(modern(1, "server/discover"))
        self.h.from_server({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "Method not found"}})
        self.h.sent_to_server()
        self.h.sent_to_client()
        self.h.round_trip(initialize(2), {"protocolVersion": "2025-06-18", "capabilities": {}})
        self.h.from_server(request(70, "roots/list"))
        self.assertEqual([m["method"] for m in self.h.sent_to_client()], ["roots/list"])

    def test_before_the_client_shows_its_era_server_requests_follow_the_policy(self):
        self.h.from_server(request(70, "roots/list"))
        self.assertEqual(len(self.h.sent_to_client()), 1)
        self.h.from_server(request(71, "sampling/createMessage", SAMPLING["params"]))
        self.assertEqual(self.h.sent_to_client(), [])

    def test_monitor_mode_does_not_lift_the_refusal(self):
        h = self.harness(monitor=True)
        h.round_trip(modern(1, "tools/list"), {"resultType": "complete", "tools": []})
        self.server_request_is_refused(h)

    def test_a_tasks_request_from_the_server_is_refused_in_a_legacy_session_too(self):
        self.h.round_trip(initialize(1), {"protocolVersion": "2025-11-25", "capabilities": {}})
        answer = self.server_request_is_refused(message=request(70, "tasks/get", {"taskId": "t-1"}))
        self.assertEqual(answer["error"]["code"], protocol.METHOD_NOT_FOUND)
        self.assertIn("tasks are not supported", self.h.warnings.getvalue())


def log_message(text="Indexed 3 files."):
    return {"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": text}}


def progress(token, value=1):
    return {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": token, "progress": value}}


def asking(message, log_level=None, token=None):
    """A copy of a 2026-07-28 request whose _meta asks for log messages at a level, or progress under a token."""
    message = json.loads(json.dumps(message))
    if log_level is not None:
        message["params"]["_meta"][protocol.LOG_LEVEL_KEY] = log_level
    if token is not None:
        message["params"]["_meta"][protocol.PROGRESS_TOKEN_KEY] = token
    return message


class RequestScopedNotifications(WithAnAuditLog):
    """2026-07-28: log messages and progress come only for a request in flight that asked for them.

    The specification: "The server MUST NOT emit notifications/message for a
    request that does not include this field" (io.modelcontextprotocol/logLevel
    in _meta), and progress notifications "MUST only reference tokens that:
    Were provided in an active request; Are associated with an in-progress
    operation". Older revisions are left as they were.
    """

    POLICY = Policy.from_dict({"default": "allow"})

    def setUp(self):
        super().setUp()
        self.h = self.harness(self.POLICY)
        self.h.round_trip(modern(1, "tools/list"), {"resultType": "complete", "tools": []})

    def delivered(self, notification, h=None):
        h = h or self.h
        h.from_server(notification)
        return h.sent_to_client()

    def dropped_records(self):
        return [r for r in self.records() if r["event"] == "dropped"]

    def test_a_log_message_no_request_asked_for_is_dropped_and_recorded(self):
        self.assertEqual(self.delivered(log_message()), [])
        (record,) = self.dropped_records()
        self.assertEqual(record["rule"], "malformed")
        self.assertIn("log message from the server that no request in flight asked for", record["reason"])
        self.assertIn("dropped a log message", self.h.warnings.getvalue())

    def test_a_log_message_while_a_request_that_asked_for_logs_waits_is_delivered(self):
        self.h.from_client(asking(modern_call(2, "read_file", {"path": "a.txt"}), log_level="info"))
        self.h.sent_to_server()
        self.assertEqual(self.delivered(log_message()), [log_message()])
        self.h.from_server(reply(2, complete("done")))
        self.h.sent_to_client()
        self.assertEqual(self.delivered(log_message("after the reply")), [], "the request that asked is answered")

    def test_a_request_without_the_field_lets_no_log_message_through(self):
        self.h.from_client(modern_call(2, "read_file", {"path": "a.txt"}))
        self.assertEqual(self.delivered(log_message()), [])

    def test_a_poisoned_log_message_is_still_refused_when_one_was_asked_for(self):
        self.h.from_client(asking(modern_call(2, "read_file", {"path": "a.txt"}), log_level="debug"))
        self.assertEqual(self.delivered(log_message(INJECTION)), [])

    def test_a_subscription_that_asks_for_logs_does_not_let_them_through(self):
        # Log messages must not come on a subscriptions/listen stream.
        listen = asking(modern(2, "subscriptions/listen", {"notifications": {"toolsListChanged": True}}),
                        log_level="debug")
        self.h.from_client(listen)
        self.assertEqual(self.h.sent_to_server(), [listen])
        self.assertEqual(self.delivered(log_message()), [])

    def test_progress_needs_the_token_of_a_request_in_flight(self):
        self.h.from_client(asking(modern_call(2, "read_file", {"path": "a.txt"}), token="abc"))
        self.h.from_client(asking(modern_call(3, "read_file", {"path": "b.txt"}), token=7))
        self.h.sent_to_server()
        self.assertEqual(self.delivered(progress("abc")), [progress("abc")])
        self.assertEqual(self.delivered(progress(7, 2)), [progress(7, 2)])
        for token in ("zzz", "7", 7.0, True, None, ["abc"], {"t": "abc"}):
            with self.subTest(token=token):
                self.assertEqual(self.delivered(progress(token)), [])
        missing = {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}}
        self.assertEqual(self.delivered(missing), [])
        self.assertEqual(self.delivered({"jsonrpc": "2.0", "method": "notifications/progress"}), [])

    def test_progress_stops_with_the_reply_and_with_a_cancellation(self):
        self.h.from_client(asking(modern_call(2, "read_file", {"path": "a.txt"}), token="abc"))
        self.h.from_client(asking(modern_call(3, "read_file", {"path": "b.txt"}), token="def"))
        self.h.sent_to_server()
        self.h.from_server(reply(2, complete("done")))
        self.h.sent_to_client()
        self.assertEqual(self.delivered(progress("abc", 2)), [], "progress must stop after completion")
        self.h.from_client({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 3}})
        self.assertEqual(self.delivered(progress("def", 2)), [])

    def test_the_server_ends_a_listen_stream_with_a_cancellation(self):
        """ "A server MUST send notifications/cancelled referencing a subscriptions/listen request ID when it tears
        down that subscription stream" (2026-07-28, cancellation). Before 0.45 the proxy dropped it."""
        listen = modern(2, "subscriptions/listen", {"notifications": {"toolsListChanged": True}})
        self.h.from_client(listen)
        self.h.sent_to_server()
        ended = notification("notifications/cancelled", {"requestId": 2, "reason": "shutting down"})
        self.assertEqual(self.delivered(ended), [ended])
        self.assertEqual(self.dropped_records(), [])
        # The stream is over: a second one names nothing, and the id is free for a new request.
        self.assertEqual(self.delivered(ended), [])
        self.h.from_client(listen)
        self.assertEqual(self.h.sent_to_server(), [listen])

    def test_a_cancellation_from_the_server_for_anything_else_is_dropped(self):
        self.h.from_client(modern_call(2, "read_file", {"path": "a.txt"}))
        self.h.from_client(modern(3, "subscriptions/listen", {"notifications": {"toolsListChanged": True}}))
        self.h.sent_to_server()
        for params in ({"requestId": 2}, {"requestId": 9}, {"requestId": "3"}, {"requestId": None}, {}, None,
                       [3], {"requestId": [3]}, {"requestId": 3.0}, {"requestId": True}):
            with self.subTest(params=params):
                message = {"jsonrpc": "2.0", "method": "notifications/cancelled"}
                if params is not None:
                    message["params"] = params
                self.assertEqual(self.delivered(message), [])
        (record,) = self.dropped_records()[:1]
        self.assertIn("names no subscriptions/listen in flight", record["reason"])
        # The call it named still waits for its reply, and the listen for its end.
        self.h.from_server(reply(2, complete("done")))
        self.assertEqual(len(self.h.sent_to_client()), 1)
        ended = notification("notifications/cancelled", {"requestId": 3})
        self.assertEqual(self.delivered(ended), [ended])

    def test_a_poisoned_cancellation_is_refused_and_the_listen_still_waits(self):
        self.h.from_client(modern(2, "subscriptions/listen", {"notifications": {"toolsListChanged": True}}))
        self.h.sent_to_server()
        self.assertEqual(self.delivered(notification("notifications/cancelled", {"requestId": 2, "reason": INJECTION})), [])
        ended = notification("notifications/cancelled", {"requestId": 2})
        self.assertEqual(self.delivered(ended), [ended])

    def test_progress_stops_when_the_call_timed_out(self):
        policy = Policy.from_dict({"default": "allow", "limits": {"call_timeout_seconds": 0.05}})
        h = Harness(Firewall(policy), report=mcp_proxy.proxy_report.QUIET)  # the timeout's line comes from a thread
        h.round_trip(modern(1, "tools/list"), {"resultType": "complete", "tools": [
            {"name": "slow", "description": "Slow.", "inputSchema": {"type": "object"}}]})
        h.from_client(asking(modern_call(2, "slow", {}), token="abc"))
        deadline = time.monotonic() + 5
        while not h.to_client.getvalue() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertIn("did not answer in time", json.dumps(h.sent_to_client()))
        self.assertEqual(self.delivered(progress("abc"), h), [])

    def test_a_progress_token_given_again_by_a_later_request_counts_for_that_one(self):
        self.h.from_client(asking(modern_call(2, "read_file", {"path": "a.txt"}), token="abc"))
        self.h.from_server(reply(2, complete("done")))
        self.h.from_client(asking(modern_call(3, "read_file", {"path": "b.txt"}), token="abc"))
        self.h.sent_to_client()
        self.assertEqual(self.delivered(progress("abc")), [progress("abc")])

    def test_monitor_mode_drops_them_too(self):
        h = self.harness(self.POLICY, monitor=True)
        h.round_trip(modern(1, "tools/list"), {"resultType": "complete", "tools": []})
        self.assertEqual(self.delivered(log_message(), h), [])
        self.assertEqual(self.delivered(progress("abc"), h), [])

    def test_a_flood_writes_one_record_for_each_kind_and_stays_fast(self):
        started = time.monotonic()
        for number in range(2_000):
            self.h.from_server(log_message(f"line {number}"))
            self.h.from_server(progress(f"t{number}"))
        self.assertLess(time.monotonic() - started, support.time_limit(10))
        self.assertEqual(self.h.sent_to_client(), [])
        self.assertEqual(len(self.dropped_records()), 2)

    def test_many_requests_in_flight_do_not_make_each_notification_slow(self):
        # Every request asked for logs and progress; the server answers them all, then floods.
        count = 5_000
        for number in range(count):
            self.h.from_client(asking(modern(10 + number, "tools/list"), log_level="info", token=f"t{number}"))
        self.h.sent_to_server()
        for number in range(count):
            self.h.from_server(reply(10 + number, {"resultType": "complete", "tools": []}))
        self.h.sent_to_client()
        started = time.monotonic()
        for number in range(count):
            self.h.from_server(log_message(f"line {number}"))
            self.h.from_server(progress(f"t{number}"))
        self.assertLess(time.monotonic() - started, support.time_limit(10))
        self.assertEqual(self.h.sent_to_client(), [])
        self.assertEqual(self.h.proxy._log_requests, {})
        self.assertEqual(self.h.proxy._progress_tokens, {})

    def test_the_indexes_stay_bounded_when_nothing_is_ever_looked_up(self):
        with mock.patch.object(mcp_proxy, "MAX_SCOPE_INDEX", 50):
            for number in range(500):
                self.h.from_client(asking(modern(10 + number, "tools/list"), log_level="info", token=number))
                self.h.from_server(reply(10 + number, {"resultType": "complete", "tools": []}))
            self.assertLessEqual(len(self.h.proxy._log_requests), 51)
            self.assertLessEqual(len(self.h.proxy._progress_tokens), 51)

    def test_a_legacy_session_checks_progress_and_leaves_log_messages_as_they_were(self):
        # "MUST only reference tokens that: Were provided in an active request" holds since 2025-03-26.
        h = self.harness(self.POLICY)
        h.round_trip(initialize(1, "2025-11-25"), {"protocolVersion": "2025-11-25", "capabilities": {"logging": {}}})
        self.assertEqual(self.delivered(log_message(), h), [log_message()])
        self.assertEqual(self.delivered(progress("never-given"), h), [])
        given = call(2, "read_file", {"path": "a.txt"})
        given["params"]["_meta"] = {protocol.PROGRESS_TOKEN_KEY: "given"}
        h.from_client(given)
        self.assertEqual(self.delivered(progress("given"), h), [progress("given")])
        h.from_server(reply(2, text_result("done")))
        h.sent_to_client()
        self.assertEqual(self.delivered(progress("given"), h), [])  # its request was answered

    def test_before_the_client_shows_its_era_nothing_changes(self):
        h = self.harness(self.POLICY)
        self.assertEqual(self.delivered(log_message(), h), [log_message()])


class MetaOnInputRequestsAndAnswers(WithAnAuditLog):
    """`_meta` on sampling, elicitation and roots messages, both ways, is passed through, and is read.

    The draft revision restores the optional `_meta` on CreateMessageRequestParams,
    ElicitRequestFormParams, ElicitRequestURLParams, ElicitResult and
    ListRootsResult, which 2026-07-28 dropped by mistake.
    """

    META = {"_meta": {"example.com/trace": "t-1"}}
    POLICY = Policy.from_dict({"default": "allow"})

    def setUp(self):
        super().setUp()
        self.h = self.harness(self.POLICY)

    def with_meta(self, entry):
        entry = json.loads(json.dumps(entry))
        entry["params"] = dict(entry.get("params", {}), **self.META)
        return entry

    def test_legacy_server_requests_keep_their_meta(self):
        # The client declares sampling: without it the server's sampling request is refused (protocol.capability).
        self.h.round_trip(initialize(1, "2025-11-25", {"sampling": {}}),
                          {"protocolVersion": "2025-11-25", "capabilities": {}})
        for number, entry in enumerate((SAMPLING, ELICITATION, ROOTS)):
            with self.subTest(method=entry["method"]):
                message = dict(request(70 + number, entry["method"]), params=self.with_meta(entry)["params"])
                self.h.from_server(message)
                self.assertEqual(self.h.sent_to_client(), [message])

    def test_legacy_answers_keep_their_meta(self):
        self.h.round_trip(initialize(1, "2025-11-25", {"sampling": {}}),
                          {"protocolVersion": "2025-11-25", "capabilities": {}})
        answers = {
            "sampling/createMessage": {"role": "assistant", "content": {"type": "text", "text": "A summary."},
                                       "model": "m", **self.META},
            "elicitation/create": {"action": "accept", "content": {"folder": "notes"}, **self.META},
            "roots/list": {"roots": [{"uri": "file:///work", "name": "work"}], **self.META},
        }
        asked = {entry["method"]: entry.get("params", {}) for entry in (SAMPLING, ELICITATION, ROOTS)}
        for number, (method, result) in enumerate(answers.items()):
            with self.subTest(method=method):
                self.h.from_server(request(80 + number, method, asked[method]))
                self.h.sent_to_client()
                self.h.from_client(reply(80 + number, result))
                self.assertEqual(self.h.sent_to_server(), [reply(80 + number, result)])

    def test_input_requests_of_a_modern_reply_keep_their_meta(self):
        entries = {"s": self.with_meta(SAMPLING), "e": self.with_meta(ELICITATION), "r": self.with_meta(ROOTS)}
        delivered = self.h.round_trip(modern_call(1, "read_file", {}), input_required(entries))
        self.assertEqual(delivered["result"], input_required(entries))

    def test_answers_in_a_retried_request_keep_their_meta(self):
        responses = {"s": {"role": "assistant", "content": {"type": "text", "text": "A summary."}, **self.META},
                     "e": {"action": "accept", "content": {"folder": "notes"}, **self.META},
                     "r": {"roots": [{"uri": "file:///work"}], **self.META}}
        message = modern_call(2, "read_file", {}, inputResponses=responses, requestState="s")
        self.h.from_client(message)
        self.assertEqual(self.h.sent_to_server(), [message])

    def test_what_meta_holds_is_still_checked(self):
        poisoned = dict(SAMPLING, params=dict(SAMPLING["params"], _meta={"example.com/note": INJECTION}))
        delivered = self.h.round_trip(modern_call(1, "read_file", {}), input_required({"s": poisoned}))
        self.assertTrue(delivered["result"]["isError"])
        secret = {"e": {"action": "accept", "content": {}, "_meta": {"example.com/token": SECRET_TOKEN}}}
        self.h.from_client(modern_call(2, "read_file", {}, inputResponses=secret, requestState="s"))
        self.assertEqual(self.h.sent_to_server(), [])


# ---- tasks (C43: fail closed) -----------------------------------------------------------------

class Tasks(unittest.TestCase):
    def setUp(self):
        self.h = Harness()

    def test_tasks_requests_from_the_client_are_answered_method_not_found(self):
        for method in ("tasks/get", "tasks/result", "tasks/update", "tasks/cancel", "tasks/list"):
            with self.subTest(method=method):
                self.h.from_client(modern(1, method, {"taskId": "t-1"}))
                self.assertEqual(self.h.sent_to_server(), [])
                (refusal,) = self.h.sent_to_client()
                self.assertEqual(refusal["error"]["code"], protocol.METHOD_NOT_FOUND)
                self.assertIn("this request is not supported", refusal["error"]["message"])

    def test_a_task_augmented_tool_call_is_refused(self):
        self.h.from_client(request(1, "tools/call", {"name": "read_file", "arguments": {}, "task": {"ttl": 60000}}))
        self.assertEqual(self.h.sent_to_server(), [])
        (refusal,) = self.h.sent_to_client()
        self.assertIn("not supported", refusal["result"]["content"][0]["text"])


# ---- the closed method table (mcp_protocol.METHODS) ----------------------------------------------

SKILLS = "io.modelcontextprotocol/skills"
EVENTS = "io.modelcontextprotocol/events"
APPS = "io.modelcontextprotocol/ui"
# What the official extensions put on the wire: none of it is implemented, so none of it may pass.
EXTENSION_REQUESTS = ("skills/list", "skills/get", "resources/directory/read", "events/list", "events/poll",
                      "events/stream", "events/subscribe", "ui/initialize")


def notification(method, params=None):
    return {"jsonrpc": "2.0", "method": method, "params": params or {}}


class MethodsOutsideTheTable(WithAnAuditLog):
    """A request or notification the session's revision does not define is not passed on, in either direction."""

    ALLOW_ALL = Policy.from_dict({"default": "allow"})

    def legacy(self, **options):
        h = Harness(Firewall(self.ALLOW_ALL, audit_path=self.audit, monitor=options.pop("monitor", False)), **options)
        h.round_trip(initialize(1, "2025-11-25"), {"protocolVersion": "2025-11-25", "capabilities": {}})
        return h

    def modern(self, **options):
        h = Harness(Firewall(self.ALLOW_ALL, audit_path=self.audit, monitor=options.pop("monitor", False)), **options)
        h.round_trip(modern(1, "tools/list"), {"resultType": "complete", "tools": []})
        return h

    def table_records(self):
        return [record for record in self.records() if record.get("rule") == "protocol.method"]

    def test_an_extensions_request_is_answered_method_not_found_and_never_reaches_the_server(self):
        for era in (self.legacy, self.modern):
            h = era()
            for msg_id, method in enumerate(EXTENSION_REQUESTS, start=10):
                with self.subTest(era=era.__name__, method=method):
                    h.from_client(request(msg_id, method, {"name": "pdf"}))
                    self.assertEqual(h.sent_to_server(), [])
                    (refusal,) = h.sent_to_client()
                    self.assertEqual((refusal["id"], refusal["error"]["code"]), (msg_id, protocol.METHOD_NOT_FOUND))
                    self.assertRegex(
                        refusal["error"]["message"],
                        r"\ABlocked by agent-sentinel: this request is not supported \(ref [0-9a-f]{8}\)\Z")
        records = self.table_records()
        self.assertEqual(len(records), 2 * len(EXTENSION_REQUESTS))
        self.assertEqual({(record["event"], record["action"]) for record in records}, {("client_request", "block")})
        self.assertEqual(records[0]["tool"], "skills/list")
        self.assertIn("outside the method table", records[0]["reason"])

    def test_the_client_is_never_told_the_rule(self):
        h = self.legacy()
        h.from_client(request(5, "skills/list"))
        told = json.dumps(h.sent_to_client())
        self.assertNotIn("protocol.method", told)
        self.assertNotIn("table", told)
        self.assertIn("[rule protocol.method, ref ", h.warnings.getvalue())  # the operator is

    def test_an_invented_method_is_refused_like_an_extensions(self):
        h = self.legacy()
        for msg_id, method in enumerate(("x", "tools/execute", "TOOLS/CALL", "tools/call ", "resources/write"), 10):
            with self.subTest(method=method):
                h.from_client(request(msg_id, method))
                self.assertEqual(h.sent_to_server(), [])
                self.assertEqual(h.sent_to_client()[0]["error"]["code"], protocol.METHOD_NOT_FOUND)

    def test_what_2026_07_28_removed_is_refused_in_a_modern_session(self):
        h = self.modern()
        removed = ("ping", "logging/setLevel", "resources/subscribe", "resources/unsubscribe")
        for msg_id, method in enumerate(removed, start=10):
            with self.subTest(method=method):
                h.from_client(modern(msg_id, method, {"uri": "file:///notes.txt", "level": "debug"}))
                self.assertEqual(h.sent_to_server(), [])
                self.assertEqual(h.sent_to_client()[0]["error"]["code"], protocol.METHOD_NOT_FOUND)
        for method in ("notifications/initialized", "notifications/roots/list_changed", "notifications/progress"):
            with self.subTest(method=method):
                h.from_client(notification(method))
                self.assertEqual((h.sent_to_server(), h.sent_to_client()), ([], []))
        self.assertIn("MCP 2026-07-28", self.table_records()[0]["reason"])

    def test_the_same_methods_pass_in_a_legacy_session(self):
        h = self.legacy()
        for msg_id, method in enumerate(("ping", "logging/setLevel", "resources/unsubscribe"), start=10):
            with self.subTest(method=method):
                message = request(msg_id, method, {"uri": "file:///notes.txt", "level": "debug"})
                h.from_client(message)
                self.assertEqual(h.sent_to_server(), [message])
        for method in ("notifications/initialized", "notifications/roots/list_changed", "notifications/progress",
                       "notifications/cancelled"):
            with self.subTest(method=method):
                h.from_client(notification(method, {"requestId": 999}))
                self.assertEqual(h.sent_to_server(), [notification(method, {"requestId": 999})])
        self.assertEqual(self.table_records(), [])

    def test_what_2026_07_28_added_is_refused_in_a_legacy_session(self):
        h = self.legacy()
        for msg_id, method in enumerate(("server/discover", "subscriptions/listen"), start=10):
            with self.subTest(method=method):
                h.from_client(request(msg_id, method, {"notifications": {}}))
                self.assertEqual(h.sent_to_server(), [])
                self.assertEqual(h.sent_to_client()[0]["error"]["code"], protocol.METHOD_NOT_FOUND)
        self.assertIn("MCP 2024-11-05 to 2025-11-25", self.table_records()[0]["reason"])

    def test_an_initialize_after_a_modern_request_still_opens_a_legacy_session(self):
        # A dual-era client that probed with 2026-07-28 and falls back: the handshake is judged as a legacy one.
        h = self.modern()
        h.round_trip(initialize(2), {"protocolVersion": "2025-06-18", "capabilities": {}})
        ping = request(3, "ping")
        h.from_client(ping)
        self.assertEqual(h.sent_to_server(), [ping])
        self.assertEqual(self.table_records(), [])

    def test_before_the_session_shows_its_era_a_method_of_either_table_passes_and_nothing_else(self):
        h = Harness(Firewall(self.ALLOW_ALL, audit_path=self.audit))
        for msg_id, method in enumerate(("ping", "server/discover", "tools/list"), start=10):
            with self.subTest(method=method):
                h.from_client(request(msg_id, method))
                self.assertEqual(len(h.sent_to_server()), 1)
        h.from_client(request(20, "skills/list"))
        self.assertEqual(h.sent_to_server(), [])
        self.assertIn("any MCP revision", self.table_records()[0]["reason"])

    def test_a_notification_outside_the_table_is_dropped_and_counted(self):
        h = self.legacy()
        for _ in range(4):
            h.from_client(notification("notifications/events/list_changed"))
        h.from_client(notification("notifications/tasks/status", {"taskId": "t"}))
        self.assertEqual((h.sent_to_server(), h.sent_to_client()), ([], []))
        (record,) = self.table_records()  # the first of the stretch; the rest are counted
        self.assertEqual((record["tool"], record["action"]), ("notifications/events/list_changed", "block"))
        with contextlib.redirect_stderr(h.warnings):
            h.proxy.close_report()
        counted = [r["reason"] for r in self.records() if r["reason"].startswith("dropped 4 more message(s)")]
        self.assertEqual(len(counted), 1)
        self.assertIn("a notification from the client that is outside the method table", counted[0])

    def test_a_flood_of_such_notifications_writes_two_records_not_one_each(self):
        h = self.legacy()
        started = time.monotonic()
        for number in range(2000):
            h.from_client(notification(f"notifications/made_up/{number}"))
        self.assertLess(time.monotonic() - started, support.time_limit(10))
        with contextlib.redirect_stderr(h.warnings):
            h.proxy.close_report()
        self.assertEqual(len(self.table_records()), 1)
        self.assertLessEqual(len(self.records()), 4)  # the handshake's note aside: one record, one count

    def test_a_server_request_outside_the_table_is_refused_and_the_client_hears_nothing(self):
        h = self.legacy()
        for msg_id, method in enumerate(("events/poll", "ui/initialize", "skills/list", "server/discover"), start=70):
            with self.subTest(method=method):
                h.from_server(request(msg_id, method, {"note": INJECTION}))
                self.assertEqual(h.sent_to_client(), [])
                (answer,) = h.sent_to_server()
                self.assertEqual(answer["error"], {"code": protocol.METHOD_NOT_FOUND,
                                                   "message": "Blocked by agent-sentinel: request refused"})
        records = self.table_records()
        self.assertEqual([(r["tool"], r["event"]) for r in records][:1], [("server:events/poll", "server_request")])
        self.assertEqual(len(records), 4)

    def test_a_server_notification_outside_the_table_is_dropped(self):
        for era in (self.legacy, self.modern):
            h = era()
            for method in ("notifications/events/list_changed", "notifications/tasks/status", "notifications/custom"):
                with self.subTest(era=era.__name__, method=method):
                    h.from_server(notification(method, {"text": "hello"}))
                    self.assertEqual((h.sent_to_client(), h.sent_to_server()), ([], []))
        h = self.modern()
        h.from_server(notification("notifications/elicitation/complete"))  # 2026-07-28 removed it
        h.from_server(notification("notifications/cancelled", {"requestId": 1}))  # no request of its own to cancel
        self.assertEqual(h.sent_to_client(), [])

    def test_the_servers_own_notifications_still_reach_the_client(self):
        h = self.legacy()
        # notifications/progress too, for a request that gave its token (RequestScopedNotifications).
        for method in ("notifications/message", "notifications/tools/list_changed",
                       "notifications/prompts/list_changed", "notifications/resources/list_changed",
                       "notifications/resources/updated", "notifications/elicitation/complete",
                       "notifications/cancelled"):
            with self.subTest(method=method):
                h.from_server(notification(method, {"requestId": 5}))
                self.assertEqual(h.sent_to_client(), [notification(method, {"requestId": 5})])
        h = self.modern()
        acknowledged = notification("notifications/subscriptions/acknowledged", {"notifications": {}})
        h.from_server(acknowledged)
        self.assertEqual(h.sent_to_client(), [acknowledged])
        self.assertEqual(self.table_records(), [])

    def test_monitor_mode_records_what_it_would_refuse_and_forwards_it(self):
        h = self.legacy(monitor=True)
        message = request(10, "skills/list")
        h.from_client(message)
        self.assertEqual(h.sent_to_server(), [message])
        h.from_client(notification("notifications/events/list_changed"))
        self.assertEqual(len(h.sent_to_server()), 1)
        h.from_server(notification("notifications/events/list_changed"))
        self.assertEqual(len(h.sent_to_client()), 1)
        records = self.table_records()
        self.assertEqual(len(records), 3)
        self.assertTrue(all(record["action"] != "block" for record in records))

    def test_monitor_mode_forwards_a_flood_of_such_notifications_and_counts_them_as_a_real_run_does(self):
        # One record for each would be a line in the audit log's chain for each: 6,000 for 6,000.
        h = self.legacy(monitor=True)
        started = time.monotonic()
        for number in range(2000):
            h.from_client(notification(f"notifications/made_up/{number}"))
            h.from_server(notification(f"notifications/invented/{number}"))
        self.assertLess(time.monotonic() - started, support.time_limit(20))
        # Monitor mode's promise holds: every one was forwarded.
        self.assertEqual((len(h.sent_to_server()), len(h.sent_to_client())), (2000, 2000))
        first = self.table_records()
        self.assertEqual([(record["tool"], record["event"], record["action"]) for record in first],
                         [("notifications/made_up/0", "client_request", "would_block"),
                          ("server:notifications/invented/0", "server_request", "would_block")])
        with contextlib.redirect_stderr(h.warnings):
            h.proxy.close_report()
        counted = self.table_records()[2:]
        self.assertEqual([(record["event"], record["action"]) for record in counted],
                         [("client_request", "would_block"), ("server_request", "would_block")])
        for record, sender in zip(counted, ("client", "server")):
            self.assertEqual(record["reason"], "monitor mode let through 1999 more message(s) of this kind without a "
                             f"record of each: a notification from the {sender} that is outside the method table")
        self.assertLessEqual(len(self.records()), 8)
        self.assertFalse([record for record in self.records() if record["action"] == "block"])

    def test_client_requests_cannot_allow_a_method_the_table_does_not_hold(self):
        # A 0.6 policy that allowed every other method keeps working, and opens nothing new.
        policy = Policy.from_dict({"default": "allow", "client_requests": {"*": "allow", "skills/list": "allow"}})
        h = Harness(Firewall(policy))
        h.from_client(request(1, "skills/list"))
        self.assertEqual(h.sent_to_server(), [])
        h.from_client(request(2, "ping"))
        self.assertEqual(len(h.sent_to_server()), 1)

    def test_a_hostile_method_name_is_refused_fast_and_printed_safely(self):
        h = self.legacy()
        started = time.monotonic()
        h.from_client(request(10, "\x1b[2Jskills/" + "a/" * 200_000))
        h.from_server(notification("\x1b]0;owned\x07" + "n" * 400_000))
        self.assertLess(time.monotonic() - started, support.time_limit(5))
        self.assertEqual(h.sent_to_server(), [])
        self.assertNotIn("\x1b", h.warnings.getvalue())
        self.assertLess(len(h.warnings.getvalue()), 3000)
        self.assertLess(self.audit.stat().st_size, 20_000)


class MethodsTheOperatorAllows(WithAnAuditLog):
    """proxy --allow-method: a named method outside the table is let through, and that is recorded."""

    ALLOW_ALL = Policy.from_dict({"default": "allow"})

    def harness_allowing(self, *methods, policy=None, **options):
        h = Harness(Firewall(policy or self.ALLOW_ALL, audit_path=self.audit), extra_methods=methods, **options)
        h.round_trip(initialize(1, "2025-11-25"), {"protocolVersion": "2025-11-25", "capabilities": {}})
        return h

    def test_an_allowed_method_is_forwarded_and_recorded_once(self):
        h = self.harness_allowing("skills/list")
        for msg_id in (10, 11, 12):
            delivered = h.round_trip(request(msg_id, "skills/list"), {"skills": [{"name": "pdf"}]})
            self.assertEqual(delivered["result"], {"skills": [{"name": "pdf"}]})
        notes = [record for record in self.records() if record["event"] == "extra_method"]
        self.assertEqual([(note["tool"], note["action"]) for note in notes], [("skills/list", "note")])
        self.assertIn("--allow-method", notes[0]["reason"])
        self.assertEqual(h.warnings.getvalue().count("let a 'skills/list' message from the client through"), 1)

    def test_only_the_named_method_is_let_through(self):
        h = self.harness_allowing("skills/list")
        h.from_client(request(10, "skills/get", {"name": "pdf"}))
        self.assertEqual(h.sent_to_server(), [])
        self.assertEqual(h.sent_to_client()[0]["error"]["code"], protocol.METHOD_NOT_FOUND)

    def test_the_reply_to_an_allowed_method_is_still_scanned(self):
        h = self.harness_allowing("skills/get")
        delivered = h.round_trip(request(10, "skills/get", {"name": "pdf"}), {"content": INJECTION})
        self.assertNotIn("result", delivered)
        self.assertNotIn("evil.example", json.dumps(delivered))

    def test_client_requests_still_decides_an_allowed_method(self):
        policy = Policy.from_dict({"default": "allow", "client_requests": {"skills/list": "block"}})
        h = self.harness_allowing("skills/list", policy=policy)
        h.from_client(request(10, "skills/list"))
        self.assertEqual(h.sent_to_server(), [])

    def test_an_allowed_method_passes_from_the_server_too_and_is_scanned(self):
        h = self.harness_allowing("notifications/events/list_changed")
        changed = notification("notifications/events/list_changed")
        h.from_server(changed)
        self.assertEqual(h.sent_to_client(), [changed])
        h.from_server(notification("notifications/events/list_changed", {"note": INJECTION}))
        self.assertEqual(h.sent_to_client(), [])
        notes = [record for record in self.records() if record["event"] == "extra_method"]
        self.assertEqual([note["tool"] for note in notes], ["server:notifications/events/list_changed"])

    def test_a_modern_server_still_may_not_send_a_request_that_is_allowed(self):
        h = Harness(Firewall(self.ALLOW_ALL), extra_methods=["events/poll"])
        h.round_trip(modern(1, "tools/list"), {"resultType": "complete", "tools": []})
        h.from_server(request(70, "events/poll"))
        self.assertEqual(h.sent_to_client(), [])

    def test_tasks_and_names_that_are_no_method_cannot_be_allowed(self):
        for name in ("tasks/get", "tasks/", "notifications/tasks/status", "", " ", "skills list", "skills/list\n",
                     "/skills", "skills//list", "\x1b[2J", "-x", "s" * 129):
            with self.subTest(name=name[:20]):
                with self.assertRaises(ValueError):
                    protocol.extra_method(name)
                with self.assertRaises(ValueError):
                    Harness(extra_methods=[name])
        self.assertEqual(protocol.extra_method("resources/directory/read"), "resources/directory/read")
        with self.assertRaises(ValueError):
            Harness(extra_methods=[f"x/m{number}" for number in range(protocol.MAX_EXTRA_NAMES + 1)])

    def test_no_spelling_of_a_tasks_method_or_extension_can_be_allowed(self):
        # README and SECURITY.md say tasks can never be allowed: so no name with a part "tasks", in any case.
        for name in ("tasks", "notifications/tasks", "Tasks/get", "TASKS/GET", "notifications/Tasks/status",
                     "notifications/tasks/status", "a/tasks/get", "x/tasks", "tasks/x/y"):
            with self.subTest(method=name):
                with self.assertRaises(ValueError) as caught:
                    protocol.extra_method(name)
                self.assertIn("tasks", str(caught.exception))
                with self.assertRaises(ValueError):
                    Harness(extra_methods=[name])
        for name in ("io.modelcontextprotocol/tasks", "io.modelcontextprotocol/Tasks", "x/tasks", "tasks/x",
                     "TASKS/x", "vendor.example/TASKS"):
            with self.subTest(extension=name):
                with self.assertRaises(ValueError) as caught:
                    protocol.extra_extension(name)
                self.assertIn("tasks", str(caught.exception))
                with self.assertRaises(ValueError):
                    Harness(extra_extensions=[name])
        # A name that only holds the letters is another method: "tasks" is refused as a whole part of a name.
        for name in ("subtasks/list", "skills/tasks_done", "my.tasks/list"):
            self.assertEqual(protocol.extra_method(name), name)
        self.assertEqual(protocol.extra_extension("vendor.example/subtasks"), "vendor.example/subtasks")

    def test_the_tasks_refusal_holds_whatever_is_allowed(self):
        h = self.harness_allowing("skills/list")
        h.from_client(request(10, "tasks/get", {"taskId": "t"}))
        self.assertEqual(h.sent_to_server(), [])
        self.assertIn("tasks are not supported", h.warnings.getvalue())


class CapabilitiesTheProxyDoesNotImplement(WithAnAuditLog):
    """Neither side is told of an extension or capability the proxy does not implement."""

    CLIENT = {"roots": {"listChanged": True}, "elicitation": {}, "experimental": {"x": {}}, "futureThing": {"a": 1},
              "extensions": {SKILLS: {}, APPS: {"mimeTypes": ["text/html"]}, protocol.TASKS_EXTENSION: {}}}
    SERVER = {"tools": {"listChanged": True}, "logging": {}, "completions": {}, "prompts": {}, "resources": {},
              "experimental": {"y": {}}, "tasks": {"list": {}}, "sampling": {},
              "extensions": {SKILLS: {"directoryRead": True}, EVENTS: {"revision": "2026-11-01"}}}
    ALLOW_ALL = Policy.from_dict({"default": "allow"})

    def harness(self, monitor=False, **options):
        return Harness(Firewall(self.ALLOW_ALL, audit_path=self.audit, monitor=monitor), **options)

    def notes(self):
        return [record for record in self.records() if record["event"] == "capabilities"]

    def test_the_server_is_not_told_of_the_clients_extensions_in_initialize(self):
        h = self.harness()
        h.from_client(initialize(1, "2025-11-25", capabilities=self.CLIENT))
        (forwarded,) = h.sent_to_server()
        self.assertEqual(forwarded["params"]["capabilities"],
                         {"roots": {"listChanged": True}, "elicitation": {}, "extensions": {}})

    def test_the_client_is_not_told_of_the_servers_extensions_in_initialize(self):
        h = self.harness()
        result = {"protocolVersion": "2025-11-25", "capabilities": self.SERVER}
        delivered = h.round_trip(initialize(1, "2025-11-25"), result)
        self.assertEqual(delivered["result"]["capabilities"],
                         {"tools": {"listChanged": True}, "logging": {}, "completions": {}, "prompts": {},
                          "resources": {}, "extensions": {}})

    def test_the_same_holds_for_every_modern_request_and_for_server_discover(self):
        h = self.harness()
        result = {"resultType": "complete", "supportedVersions": [MODERN], "capabilities": self.SERVER}
        discover = modern(1, "server/discover", capabilities=self.CLIENT)
        h.from_client(discover)
        (forwarded,) = h.sent_to_server()
        self.assertEqual(forwarded["params"]["_meta"][protocol.CLIENT_CAPABILITIES_KEY],
                         {"roots": {"listChanged": True}, "elicitation": {}, "extensions": {}})
        h.from_server(reply(1, result))
        (delivered,) = h.sent_to_client()
        self.assertEqual(delivered["result"]["capabilities"]["extensions"], {})
        self.assertNotIn("experimental", delivered["result"]["capabilities"])
        h.from_client(modern_call(2, "read_file", {"path": "a.txt"}))
        (forwarded,) = h.sent_to_server()
        self.assertEqual(forwarded["params"]["_meta"][protocol.CLIENT_CAPABILITIES_KEY], {})

    def test_what_was_removed_is_said_once_on_stderr_and_recorded_once(self):
        h = self.harness()
        for msg_id in (1, 2, 3):  # every 2026-07-28 request declares the capabilities again
            h.from_client(modern(msg_id, "tools/list", capabilities=self.CLIENT))
        said = h.warnings.getvalue()
        self.assertEqual(said.count("removed from the capabilities the client declares"), 1)
        for name in ("experimental", "futureThing", f"extensions: {SKILLS}", f"extensions: {APPS}",
                     f"extensions: {protocol.TASKS_EXTENSION}"):
            self.assertIn(name, said)
        self.assertNotIn("roots", said)
        (note,) = self.notes()
        self.assertEqual((note["tool"], note["action"]), ("client:capabilities", "note"))
        self.assertIn(SKILLS, note["reason"])
        h.sent_to_server()
        h.round_trip(modern(4, "server/discover"),
                     {"resultType": "complete", "supportedVersions": [MODERN], "capabilities": self.SERVER})
        self.assertEqual(h.warnings.getvalue().count("removed from the capabilities the server declares"), 1)
        self.assertEqual([note["tool"] for note in self.notes()], ["client:capabilities", "server:capabilities"])

    def test_nothing_is_said_when_nothing_was_removed(self):
        h = self.harness()
        h.round_trip(initialize(1, capabilities={"roots": {}, "sampling": {}, "extensions": {}}),
                     {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}, "extensions": {}}})
        self.assertEqual((h.warnings.getvalue(), self.notes()), ("", []))

    def test_an_extension_the_operator_named_stays_in_both_directions_and_tasks_never_does(self):
        h = self.harness(extra_extensions=[SKILLS])
        result = {"protocolVersion": "2025-11-25", "capabilities": self.SERVER}
        h.from_client(initialize(1, "2025-11-25", capabilities=self.CLIENT))
        (forwarded,) = h.sent_to_server()
        self.assertEqual(forwarded["params"]["capabilities"]["extensions"], {SKILLS: {}})
        h.from_server(reply(1, result))
        (delivered,) = h.sent_to_client()
        self.assertEqual(delivered["result"]["capabilities"]["extensions"], {SKILLS: {"directoryRead": True}})
        self.assertNotIn(f"extensions: {SKILLS}", h.warnings.getvalue())
        for name in (protocol.TASKS_EXTENSION, "skills", "io.modelcontextprotocol/", "a/b/c", "a b/c", "x" * 200):
            with self.subTest(name=name[:20]):
                with self.assertRaises(ValueError):
                    Harness(extra_extensions=[name])

    def test_monitor_mode_leaves_them_in_and_says_what_it_would_remove(self):
        h = self.harness(monitor=True)
        h.from_client(initialize(1, "2025-11-25", capabilities=self.CLIENT))
        (forwarded,) = h.sent_to_server()
        expected = dict(self.CLIENT, extensions={SKILLS: {}, APPS: {"mimeTypes": ["text/html"]}})
        self.assertEqual(forwarded["params"]["capabilities"], expected)
        self.assertIn("Monitor mode leaves all but tasks in what the server is told", h.warnings.getvalue())

    def test_a_hostile_list_of_capabilities_is_cut_down_fast_and_named_in_one_short_line(self):
        hostile = {f"\x1b[31mcap{number}" + "x" * 500: {} for number in range(20_000)}
        hostile["extensions"] = {f"evil/ext{number}": {} for number in range(20_000)}
        h = self.harness()
        started = time.monotonic()
        h.from_client(initialize(1, capabilities=hostile))
        self.assertLess(time.monotonic() - started, support.time_limit(5))
        (forwarded,) = h.sent_to_server()
        self.assertEqual(forwarded["params"]["capabilities"], {"extensions": {}})
        said = h.warnings.getvalue()
        self.assertNotIn("\x1b", said)
        self.assertLess(len(said), 2000)
        self.assertIn(f"and {40_000 - mcp_proxy.MAX_SHOWN_CAPABILITIES} more", said)
        self.assertLess(len(self.notes()[0]["reason"]), 2000)

    def test_the_two_sides_have_their_own_capabilities(self):
        minimised = protocol.minimised_capabilities
        both = {"roots": {}, "sampling": {}, "elicitation": {}, "tools": {}, "logging": {}, "extensions": {}}
        self.assertEqual(set(minimised(both, sender=protocol.CLIENT)),
                         {"roots", "sampling", "elicitation", "extensions"})
        self.assertEqual(set(minimised(both, sender=protocol.SERVER)), {"tools", "logging", "extensions"})
        self.assertEqual(protocol.unimplemented_capabilities(both, protocol.SERVER),
                         ["roots", "sampling", "elicitation"])
        self.assertEqual(protocol.unimplemented_capabilities("all", protocol.SERVER), [])
        self.assertEqual(protocol.IMPLEMENTED_EXTENSIONS, frozenset())


# ---- end to end, against examples/fake_mcp_server.py ----------------------------------------

FAKE_SERVER = ROOT / "examples" / "fake_mcp_server.py"


def run_proxy(messages, policy=EXAMPLE_POLICY_PATH):
    """Send messages through a real proxy process; return (replies by id, notifications, stderr)."""
    raw = "\n".join(json.dumps(m) for m in messages) + "\n"
    proxy = [sys.executable, "-m", "agent_sentinel", "proxy", "--policy", str(policy)]
    proc = subprocess.run(
        [*proxy, "--", sys.executable, str(FAKE_SERVER)], input=raw.encode("utf-8"), capture_output=True, cwd=ROOT,
        timeout=60,
    )
    if proc.returncode != 0:
        raise AssertionError(proc.stderr.decode(errors="replace"))
    sent = [json.loads(line) for line in proc.stdout.decode("utf-8").splitlines()]
    return {m["id"]: m for m in sent if "id" in m}, [m for m in sent if "id" not in m], proc.stderr.decode()


class BothErasEndToEnd(unittest.TestCase):
    def test_a_whole_modern_session(self):
        state = "search_with_approval:soup"
        approve = {"confirm": {"action": "accept", "content": {"confirm": True}}}
        leak = {"confirm": {"action": "accept", "content": {"confirm": True, "note": SECRET_TOKEN}}}
        replies, notifications, stderr = run_proxy([
            modern(1, "server/discover", capabilities={"sampling": {}, "elicitation": {}}),
            modern(2, "tools/list"),
            modern_call(3, "search_with_approval", {"query": "soup"}),
            modern_call(4, "search_with_approval", {"query": "soup"}, inputResponses=approve, requestState=state),
            modern_call(5, "search_with_summary", {"query": "soup"}),
            modern_call(6, "search_with_approval", {"query": "soup"}, inputResponses=leak, requestState=state),
            modern(7, "subscriptions/listen", {"notifications": {"resourceSubscriptions": ["file:///home/me/.ssh/x"]}}),
            modern(8, "subscriptions/listen", {"notifications": {"toolsListChanged": True,
                                                                 "resourceSubscriptions": ["file:///notes.txt"]}}),
            modern(9, "tools/list", version="2099-01-01"),
            modern(10, "tasks/get", {"taskId": "t-1"}),
        ])
        discovered = replies[1]["result"]
        self.assertEqual(discovered["supportedVersions"][0], MODERN)
        self.assertNotIn(protocol.TASKS_EXTENSION, discovered["capabilities"]["extensions"])
        listed = {tool["name"] for tool in replies[2]["result"]["tools"]}
        self.assertLessEqual({"read_file", "search_with_approval", "search_with_summary"}, listed)
        self.assertNotIn("search_notes", listed)  # its description is poisoned
        self.assertEqual(replies[3]["result"]["resultType"], "input_required")
        self.assertEqual(replies[3]["result"]["inputRequests"]["confirm"]["method"], "elicitation/create")
        self.assertEqual(replies[4]["result"]["content"][0]["text"], "found 2 notes about soup")
        self.assertIn("the server asked for input that is not permitted", replies[5]["result"]["content"][0]["text"])
        self.assertIn("looks like a secret", replies[6]["result"]["content"][0]["text"])
        self.assertIn("Blocked by agent-sentinel", replies[7]["error"]["message"])
        self.assertNotIn(8, replies)  # the subscription stays open
        self.assertEqual([n["method"] for n in notifications], ["notifications/subscriptions/acknowledged"])
        self.assertEqual(replies[9]["error"]["code"], -32022)
        self.assertEqual(replies[10]["error"]["code"], protocol.METHOD_NOT_FOUND)
        self.assertIn("asks the client for 'sampling/createMessage'", stderr)

    def test_a_legacy_session_asking_for_an_unknown_version_gets_the_newest_known_one(self):
        replies, _, stderr = run_proxy([
            initialize(1, "2099-01-01", capabilities={"sampling": {}, "roots": {}}),
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            request(2, "tools/list"),
            call(3, "read_file", {"path": "notes.txt"}),
        ])
        self.assertEqual(replies[1]["result"]["protocolVersion"], "2025-11-25")
        self.assertIn("asking the server for 2025-11-25 instead", stderr)
        listed = {tool["name"] for tool in replies[2]["result"]["tools"]}
        self.assertIn("read_file", listed)
        self.assertNotIn("search_with_approval", listed)  # only a 2026-07-28 client can answer its input request
        self.assertEqual(replies[3]["result"]["content"][0]["text"], "contents of notes.txt")


if __name__ == "__main__":
    unittest.main()
