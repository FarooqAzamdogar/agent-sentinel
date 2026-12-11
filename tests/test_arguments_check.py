"""Arguments that two programs can read differently (arguments_check, schema_checks.ambiguous_args).

The proxy checks a call's arguments as it parsed them; the server parses them
again. Two keys that a looser reader takes as one, an integer above 2^53 - 1
and JSON text with a repeated key inside a string are refused by the proxy
(rules args.key_variant, args.unsafe_integer, args.embedded_json) unless the
policy says "allow". What a JSON string decodes to is given to the secret
guard everywhere, so a key written with JSON escapes is found.
"""

import json
import tempfile
import unittest
from pathlib import Path

import support  # noqa: F401  (puts the project folder on sys.path)
from test_proxy import Harness, call, reply, request
from agent_sentinel import Firewall, Policy
from agent_sentinel import arguments_check
from agent_sentinel.arguments_check import (
    RULE_EMBEDDED_JSON, RULE_KEY_VARIANT, RULE_UNSAFE_INTEGER, SAFE_INTEGER, ambiguity, embedded_values,
)

TOOL = {"name": "write_note", "description": "Write a note", "inputSchema": {"type": "object"}}
SECRET = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0" + "P1o2N3m4L5k6J7i8"


def rule_of(arguments):
    found = ambiguity(arguments)
    return None if found is None else found.rule


class TheReading(unittest.TestCase):
    def test_ordinary_arguments_are_not_ambiguous(self):
        for arguments in ({}, {"path": "a.txt", "limit": 10, "deep": {"x": [1, 2.5, None, True]}},
                          {"text": "{not json at all"}, {"text": "[1, 2, 3]"}, {"n": SAFE_INTEGER},
                          {"n": -SAFE_INTEGER}, {"name": "ﬁle"}, {"body": '{"a": 1, "b": {"a": 2}}'}):
            self.assertIsNone(ambiguity(arguments), arguments)

    def test_keys_that_a_looser_reader_takes_as_one(self):
        self.assertEqual(rule_of({"path": "a", "Path": "b"}), RULE_KEY_VARIANT)
        self.assertEqual(rule_of({"path": "a", "path​": "b"}), RULE_KEY_VARIANT)
        self.assertEqual(rule_of({"file": "a", "ﬁle": "b"}), RULE_KEY_VARIANT)  # NFKC: the ligature fi
        self.assertEqual(rule_of({"outer": [{"to": "a", "TO": "b"}]}), RULE_KEY_VARIANT)
        self.assertEqual(rule_of({"path\x00": "a"}), RULE_KEY_VARIANT)  # a control character on its own

    def test_integers_a_javascript_server_reads_with_other_digits(self):
        self.assertEqual(rule_of({"id": SAFE_INTEGER + 1}), RULE_UNSAFE_INTEGER)
        self.assertEqual(rule_of({"ids": [1, -(SAFE_INTEGER + 2)]}), RULE_UNSAFE_INTEGER)
        self.assertIsNone(rule_of({"ratio": 1e300}))  # a float is read as a float everywhere

    def test_json_inside_a_string(self):
        self.assertEqual(rule_of({"body": '{"to": "a@x.example", "to": "b@y.example"}'}), RULE_EMBEDDED_JSON)
        self.assertEqual(rule_of({"body": '{"x": NaN}'}), RULE_EMBEDDED_JSON)
        self.assertEqual(rule_of({"body": '[{"a": 1, "A": 2}]'}), RULE_EMBEDDED_JSON)
        self.assertEqual(rule_of({"body": '{"id": 9007199254740993}'}), RULE_EMBEDDED_JSON)
        self.assertIn("twice", ambiguity({"body": '{"k": 1, "k": 2}'}).what)

    def test_the_reason_is_bounded_and_printable(self):
        found = ambiguity({"\x1b[2J" + "y" * 5000: 1})
        self.assertEqual(found.rule, RULE_KEY_VARIANT)
        self.assertLess(len(found.what), 300)
        self.assertNotIn("\x1b", found.what)

    def test_the_walk_is_bounded(self):
        deep = {"a": 1}
        for _ in range(5000):
            deep = {"a": deep}
        wide = {"k": [{"x": 1} for _ in range(arguments_check.MAX_NODES + 10)]}
        for arguments in (wide, {"s": ['{"a": 1}'] * (arguments_check.MAX_EMBEDDED + 10)},
                          {"s": '{"a": "' + "x" * (arguments_check.MAX_EMBEDDED_CHARS + 1) + '", "a": 1}'}):
            ambiguity(arguments)  # does not raise and returns
        try:
            ambiguity(deep)
        except RecursionError:
            self.fail("a deep value must not exhaust the stack")

    def test_embedded_values_decode_json_escapes(self):
        escaped = "\\u0067" + SECRET[1:]
        values = embedded_values({"body": '{"token": "' + escaped + '"}', "plain": "ghp is not JSON"})
        self.assertIn(SECRET, json.dumps(values))
        self.assertEqual(embedded_values({"text": "hello"}), [])


class TheProxy(unittest.TestCase):
    def proxy(self, policy, monitor=False):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.audit = Path(tmp.name) / "audit.jsonl"
        firewall = Firewall(Policy.from_dict({"default": "allow", **policy}), audit_path=self.audit, monitor=monitor)
        h = Harness(firewall=firewall)
        h.from_client(request("list", "tools/list"))
        h.sent_to_server()
        h.from_server(reply("list", {"tools": [TOOL]}))
        h.sent_to_client()
        return h

    def records(self):
        return [json.loads(line) for line in self.audit.read_text(encoding="utf-8").splitlines()]

    def test_the_default_refuses_and_names_the_rule(self):
        h = self.proxy({})
        h.from_client(call(1, "write_note", {"to": "a", "To": "b"}))
        h.from_client(call(2, "write_note", {"id": SAFE_INTEGER + 1}))
        h.from_client(call(3, "write_note", {"body": '{"to": "a", "to": "b"}'}))
        self.assertEqual(h.sent_to_server(), [])
        refusals = h.sent_to_client()
        self.assertEqual(len(refusals), 3)
        self.assertIn("read differently by the server", json.dumps(refusals[0]))
        rules = [record["rule"] for record in self.records() if record.get("action") == "block"]
        self.assertEqual(rules, [RULE_KEY_VARIANT, RULE_UNSAFE_INTEGER, RULE_EMBEDDED_JSON])

    def test_an_ordinary_call_goes_through(self):
        h = self.proxy({})
        h.from_client(call(1, "write_note", {"to": "a", "body": '{"x": 1}', "id": 42}))
        self.assertEqual(len(h.sent_to_server()), 1)

    def test_allow_for_one_tool_and_monitor_mode(self):
        h = self.proxy({"tools": {"write_note": {"action": "allow", "schema_checks": {"ambiguous_args": "allow"}}}})
        h.from_client(call(1, "write_note", {"id": SAFE_INTEGER + 1, "o": {"to": "a", "To": "b"}}))
        self.assertEqual(len(h.sent_to_server()), 1)
        monitor = self.proxy({}, monitor=True)
        monitor.from_client(call(1, "write_note", {"o": {"to": "a", "To": "b"}}))
        self.assertEqual(len(monitor.sent_to_server()), 1)
        self.assertEqual([r["rule"] for r in self.records() if r.get("action") == "would_block"], [RULE_KEY_VARIANT])

    def test_a_secret_in_a_key_is_not_shown_in_the_reason(self):
        h = self.proxy({"secrets": {"in_arguments": "allow"}})
        h.from_client(call(1, "write_note", {SECRET: 1, SECRET.upper(): 2}))
        self.assertEqual(h.sent_to_server(), [])
        text = self.audit.read_text(encoding="utf-8")
        self.assertNotIn(SECRET, text)
        self.assertNotIn(SECRET.upper(), text)


class TheSecretGuard(unittest.TestCase):
    def test_a_key_written_with_json_escapes_inside_a_string_is_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            firewall = Firewall(Policy.from_dict({"default": "allow"}), audit_path=Path(tmp) / "audit.jsonl")
            escaped = "\\u0067" + SECRET[1:]
            decision = firewall.check_call("write_note", {"body": '{"token": "' + escaped + '"}'})
            self.assertFalse(decision.allowed)
            self.assertTrue(decision.rule.startswith("secrets"), decision.rule)
            self.assertTrue(firewall.check_call("write_note", {"body": '{"token": "harmless"}'}).allowed)


if __name__ == "__main__":
    unittest.main()
