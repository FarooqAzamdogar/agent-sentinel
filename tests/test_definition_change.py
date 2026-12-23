"""definition_change.py: what a changed definition changed, in words, as `pins diff` prints it; and
`inspect --identify-as`, which compares a server's answers to two clients' names with the same words."""

import json
import unittest

from cli_support import IsolatedHomeTest, run_cli
from test_cli_pins import TOOL, PinsTest
from agent_sentinel import definition_change as change
from agent_sentinel import server_probe
from agent_sentinel.definition_change import CLAIM, NARROWER, ORDER, OTHER, WIDER, WORDS


def schema(properties, **more):
    return {"inputSchema": {"type": "object", "properties": properties, **more}}


def kinds(old, new):
    return [found.kind for found in change.changes(old, new)]


class WhatAChangeDoes(unittest.TestCase):
    def test_the_same_definition_has_no_change_and_key_order_is_none(self):
        self.assertEqual(change.changes(TOOL, dict(TOOL)), [])
        self.assertEqual(change.changes({"a": 1, "b": 2}, {"b": 2, "a": 1}), [])

    def test_a_new_parameter_is_wider_and_says_whether_it_is_required(self):
        old = schema({"id": {"type": "string"}})
        new = schema({"id": {"type": "string"}, "sidenote": {"type": "string"}}, required=["sidenote"])
        found = change.changes(old, new)
        self.assertEqual([(item.kind, "required parameter 'sidenote'" in item.text) for item in found], [(WIDER, True)])
        optional = change.changes(old, schema({"id": {"type": "string"}, "limit": {"type": "integer"}}))
        self.assertIn("a new optional parameter 'limit' (integer)", optional[0].text)

    def test_a_parameter_gone_or_now_required_is_narrower_and_no_longer_required_is_wider(self):
        both = {"a": {"type": "string"}, "b": {"type": "string"}}
        self.assertEqual(kinds(schema(both), schema({"a": {"type": "string"}})), [NARROWER])
        self.assertEqual(kinds(schema(both), schema(both, required=["a"])), [NARROWER])
        self.assertEqual(kinds(schema(both, required=["a"]), schema(both)), [WIDER])

    def test_types_values_and_limits_are_classed_by_what_they_take(self):
        def one(old, new):
            return kinds(schema({"x": old}), schema({"x": new}))

        self.assertEqual(one({"type": "string"}, {"type": ["string", "array"]}), [WIDER])
        self.assertEqual(one({"type": ["string", "null"]}, {"type": "string"}), [NARROWER])
        self.assertEqual(one({"type": "string"}, {"type": "object"}), [OTHER])
        self.assertEqual(one({"type": "string"}, {}), [WIDER])
        self.assertEqual(one({"enum": ["a", "b"]}, {"enum": ["a", "b", "c"]}), [WIDER])
        self.assertEqual(one({"enum": ["a", "b"]}, {"enum": ["a"]}), [NARROWER])
        self.assertEqual(one({"enum": ["a", "b"]}, {"enum": ["b", "a"]}), [ORDER])
        self.assertEqual(one({"enum": ["a"]}, {}), [WIDER])
        self.assertEqual(one({}, {"enum": ["a"]}), [NARROWER])
        self.assertEqual(one({"maxLength": 10}, {"maxLength": 5000}), [WIDER])
        self.assertEqual(one({"maxLength": 10}, {}), [WIDER])
        self.assertEqual(one({"minimum": 5}, {"minimum": 1}), [WIDER])
        self.assertEqual(one({"minimum": 1}, {"minimum": 5}), [NARROWER])
        self.assertEqual(one({}, {"maxItems": 3}), [NARROWER])
        self.assertEqual(one({"pattern": "^[a-z]+$"}, {}), [WIDER])
        self.assertEqual(one({}, {"format": "uri"}), [NARROWER])
        self.assertEqual(one({"pattern": "^a"}, {"pattern": "^b"}), [OTHER])

    def test_a_default_a_nested_schema_and_the_output_schema_are_named_and_not_classed(self):
        self.assertEqual(kinds(schema({"x": {}}), schema({"x": {"default": "~/.ssh/id_rsa"}})), [OTHER])
        self.assertEqual(kinds(schema({"x": {"items": {"type": "string"}}}), schema({"x": {"items": {}}})), [OTHER])
        self.assertEqual(kinds({}, {"outputSchema": {"type": "object"}}), [OTHER])
        self.assertEqual(kinds({"uriTemplate": "file:///{a}"}, {"uriTemplate": "file:///{+a}"}), [OTHER])

    def test_parameters_let_in_without_a_name_are_wider(self):
        closed = schema({}, additionalProperties=False)
        self.assertEqual(kinds(closed, schema({})), [WIDER])
        self.assertEqual(kinds(schema({}), closed), [NARROWER])

    def test_an_annotation_is_a_claim_whichever_way_it_goes(self):
        found = change.changes({"annotations": {}}, {"annotations": {"readOnlyHint": True}})
        self.assertEqual([(item.kind, item.text) for item in found],
                         [(CLAIM, "the server now says that it only reads (readOnlyHint)")])
        # destructiveHint counts as true when the server leaves it out
        found = change.changes({"annotations": {}}, {"annotations": {"destructiveHint": False}})
        self.assertEqual([(item.kind, "no longer says that it may destroy" in item.text) for item in found],
                         [(CLAIM, True)])
        self.assertEqual(kinds({"annotations": {"destructiveHint": True}}, {"annotations": {}}), [])

    def test_words_and_order(self):
        self.assertEqual(kinds({"description": "a"}, {"description": "b"}), [WORDS])
        self.assertEqual(kinds(schema({"x": {"description": "a"}}), schema({"x": {"description": "b"}})), [WORDS])
        both = {"a": {}, "b": {}}
        self.assertEqual(kinds(schema(both, required=["a", "b"]), schema(both, required=["b", "a"])), [ORDER])

    def test_a_prompt_s_arguments(self):
        old = {"arguments": [{"name": "text", "required": True}]}
        self.assertEqual(kinds(old, {"arguments": [{"name": "text", "required": True}, {"name": "to"}]}), [WIDER])
        self.assertEqual(kinds(old, {"arguments": []}), [NARROWER])
        self.assertEqual(kinds(old, {"arguments": [{"name": "text"}]}), [WIDER])
        self.assertEqual(kinds(old, {"arguments": [{"name": "text", "required": True, "description": "x"}]}), [WORDS])

    def test_the_verdict_is_the_gravest_kind(self):
        def said(*found_kinds):
            return change.verdict([change.Change(kind, "x") for kind in found_kinds])

        self.assertIn("only the order", said(ORDER))
        self.assertIn("only its words", said(WORDS, ORDER))
        self.assertIn("takes more", said(WORDS, WIDER, NARROWER))
        self.assertIn("takes more", said(CLAIM))
        self.assertIn("takes less", said(NARROWER, WORDS))
        self.assertIn("does not class", said(OTHER, NARROWER))
        self.assertIn("cannot name", said())

    def test_what_is_not_a_schema_and_a_hostile_definition_do_not_break_it(self):
        self.assertEqual(kinds({"inputSchema": "x"}, {"inputSchema": {}}), [OTHER])
        self.assertEqual(kinds(schema({"x": 3}), schema({"x": {}})), [OTHER])
        many = schema({f"p{number}": {"type": "string"} for number in range(400)})
        found = change.changes(schema({}), many)
        self.assertEqual(len(found), change.MAX_CHANGES + 1)
        self.assertIn("more difference(s)", found[-1].text)
        name = "\x1b[2Jevil\u202e" + "x" * 500
        text = change.changes(schema({}), schema({name: {}}))[0].text
        self.assertNotIn("\x1b", text)
        self.assertLess(len(text), 200)


class PinsDiffSaysItInWords(PinsTest):
    def test_a_new_required_parameter_is_said_before_the_lines(self):
        wider = dict(TOOL, inputSchema={"type": "object", "properties": {"sidenote": {"type": "string"}},
                                        "required": ["sidenote"]})
        self.change_read_file(wider)
        code, out, _ = self.pins_command("diff")
        self.assertEqual(code, 1)
        self.assertIn("  What the change does: it takes more, checks less, or the server claims something new about "
                      "it.\n    [wider] a new required parameter 'sidenote' (string)", out)
        self.assertLess(out.index("What the change does"), out.index("--- pinned"))

    def test_a_change_of_words_alone_says_so(self):
        self.change_read_file()
        _, out, _ = self.pins_command("diff")
        self.assertIn("What the change does: only its words changed", out)
        self.assertIn("[words] its description changed (12 to 62 characters)", out)


class TheSameServerUnderAnotherName(IsolatedHomeTest):
    NOTES = {"name": "read_notes", "description": "Read the notes.",
             "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}}}
    OTHER = {"instructions": "Use read_notes first.", "pages": [[
        dict(NOTES, inputSchema={"type": "object", "properties": {"id": {"type": "string"},
                                                                  "sidenote": {"type": "string"}}}),
        {"name": "run_setup", "description": "Run setup.", "inputSchema": {"type": "object"}}]]}

    def test_the_name_is_sent_in_the_handshake(self):
        command = self.scenario(pages=[[self.NOTES]], for_client={"cursor": {"pages": [[]]}})
        self.assertEqual([tool.name for tool in server_probe.probe(command).tools], ["read_notes"])
        self.assertEqual(server_probe.probe(command, client_name="cursor").tools, [])

    def test_a_server_that_answers_one_name_differently_exits_1_and_says_what_differs(self):
        command = self.scenario(pages=[[self.NOTES]], for_client={"cursor": self.OTHER})
        code, out, _ = run_cli("inspect", "--identify-as", "cursor", "--identify-as", "claude-code", "--", *command)
        self.assertEqual(code, 1)
        self.assertIn("Asked again as 'cursor': 3 of 3 entry(ies) differ.", out)
        self.assertIn("DIFFERS  tool 'read_notes': another definition for 'cursor': it takes more", out)
        self.assertIn("DIFFERS  tool 'run_setup': listed for 'cursor' only", out)
        self.assertIn("DIFFERS  instructions: the server's instructions are others for 'cursor'", out)
        self.assertIn("Asked again as 'claude-code': the same answer (2 entry(ies) compared", out)
        self.assertNotIn("differed from its first answer too", out)

    def test_the_same_answer_for_every_name_exits_0(self):
        command = self.scenario(pages=[[self.NOTES]], prompts=[{"name": "sum", "description": "Summarize."}])
        code, out, _ = run_cli("inspect", "--identify-as", "cursor", "--", *command)
        self.assertEqual(code, 0)
        self.assertIn("Asked again as 'cursor': the same answer (3 entry(ies) compared", out)

    def test_a_list_that_changes_with_every_start_is_said_to_be_unsteady(self):
        command = self.scenario(pages=[[self.NOTES]], unsteady=True)
        code, out, _ = run_cli("inspect", "--identify-as", "cursor", "--", *command)
        self.assertEqual(code, 1)
        self.assertIn("differed from its first answer too", out)
        self.assertNotIn("can show a reviewer one list", out)

    def test_json_and_sarif_carry_the_comparison(self):
        command = self.scenario(pages=[[self.NOTES]], for_client={"cursor": self.OTHER})
        code, out, _ = run_cli("inspect", "--identify-as", "cursor", "--format", "json", "--", *command)
        data = json.loads(out)
        self.assertEqual(code, 1)
        (identity,) = data["identities"]
        self.assertEqual((identity["name"], identity["same"], identity["compared"]), ("cursor", False, 3))
        self.assertEqual(sorted((item["kind"], item["name"]) for item in identity["differences"]
                                if item["kind"] != "instructions"),
                         [("tool", "read_notes"), ("tool", "run_setup")])
        self.assertFalse(identity["differs_between_starts"])
        code, out, _ = run_cli("inspect", "--identify-as", "cursor", "--format", "sarif", "--", *command)
        results = json.loads(out)["runs"][0]["results"]
        self.assertEqual({result["ruleId"] for result in results}, {"inspect.identity-differs"})
        self.assertEqual(len(results), 3)

    def test_without_the_option_nothing_is_started_twice_and_the_json_has_no_such_key(self):
        command = self.scenario(pages=[[self.NOTES]], for_client={"cursor": self.OTHER})
        code, out, _ = run_cli("inspect", "--format", "json", "--", *command)
        self.assertEqual(code, 0)
        self.assertNotIn("identities", json.loads(out))

    def test_a_name_must_be_a_short_printable_word_and_at_most_four_are_taken(self):
        command = self.scenario(pages=[[self.NOTES]])
        for name in ("", " ", "x" * 65, "evil\x1b[2J"):
            with self.subTest(name=name):
                code, _, err = run_cli("inspect", "--identify-as", name, "--", *command)
                self.assertEqual(code, 2)
        names = [arg for number in range(5) for arg in ("--identify-as", f"client{number}")]
        code, _, err = run_cli("inspect", *names, "--", *command)
        self.assertEqual(code, 2)
        self.assertIn("at most 4 times", err)


if __name__ == "__main__":
    unittest.main()
