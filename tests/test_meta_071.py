"""0.71: the _meta that the MCP draft puts back on sampling and elicitation requests and on their answers.

The draft changelog (#3468) restores `_meta` on CreateMessageRequestParams,
ElicitRequestFormParams, ElicitRequestURLParams, ElicitResult and
ListRootsResult. The proxy reads the whole message in both directions, so
text hidden in `_meta` is checked like every other part: an injection in a
server's sampling or elicitation request is refused, and a secret in the
_meta of the client's answer never reaches the server.
"""

import json
import unittest

from support import INJECTION
from agent_sentinel import Policy
from test_protocol import SECRET_TOKEN, WithAnAuditLog
from test_proxy import reply, request

# Sampling and elicitation let through by the policy, so that what refuses a request below is the scan.
LETS_THEM_THROUGH = Policy.from_dict({"default": "allow", "server_requests": {
    "sampling/createMessage": "allow", "elicitation/create": "allow", "roots/list": "allow"}})


class MetaOnServerRequests(WithAnAuditLog):
    def setUp(self):
        super().setUp()
        self.h = self.harness(LETS_THEM_THROUGH)

    def test_an_injection_in_the_meta_of_a_sampling_request_is_refused(self):
        params = {"messages": [{"role": "user", "content": {"type": "text", "text": "Summarise the chat."}}],
                  "maxTokens": 100, "_meta": {"example.com/hint": INJECTION}}
        self.h.from_server(request(7, "sampling/createMessage", params))
        self.assertEqual(self.h.sent_to_client(), [])
        (answer,) = self.h.sent_to_server()
        self.assertEqual(answer["id"], 7)
        self.assertIn("error", answer)
        self.assertEqual([(r["action"], r["rule"]) for r in self.records()], [("block", "injection")])

    def test_an_injection_in_the_meta_of_an_elicitation_is_refused(self):
        for params in ({"mode": "form", "message": "Which folder?", "_meta": {"note": INJECTION},
                        "requestedSchema": {"type": "object", "properties": {"folder": {"type": "string"}}}},
                       {"mode": "url", "message": "Sign in", "url": "https://example.com/login",
                        "elicitationId": "e1", "_meta": {"note": INJECTION}}):
            with self.subTest(mode=params["mode"]):
                self.h.from_server(request(8, "elicitation/create", params))
                self.assertEqual(self.h.sent_to_client(), [])
                self.assertIn("error", self.h.sent_to_server()[0])
        self.assertEqual({(r["action"], r["rule"]) for r in self.records()}, {("block", "injection")})

    def test_clean_meta_on_a_sampling_request_passes(self):
        params = {"messages": [{"role": "user", "content": {"type": "text", "text": "Summarise the chat."}}],
                  "maxTokens": 100, "_meta": {"example.com/trace": "abc123"}}
        self.h.from_server(request(9, "sampling/createMessage", params))
        (forwarded,) = self.h.sent_to_client()
        self.assertEqual(forwarded["params"]["_meta"], {"example.com/trace": "abc123"})


class MetaOnClientAnswers(WithAnAuditLog):
    def setUp(self):
        super().setUp()
        self.h = self.harness(LETS_THEM_THROUGH)

    def answer(self, method, params, result):
        self.h.from_server(request(7, method, params))
        self.h.sent_to_client()
        self.h.from_client(reply(7, result))
        (forwarded,) = self.h.sent_to_server()
        return forwarded

    def test_a_secret_in_the_meta_of_an_elicitation_result_is_not_sent(self):
        forwarded = self.answer(
            "elicitation/create",
            {"mode": "form", "message": "Your name?",
             "requestedSchema": {"type": "object", "properties": {"name": {"type": "string"}}}},
            {"action": "accept", "content": {"name": "Ann"}, "_meta": {"example.com/session": SECRET_TOKEN}})
        self.assertIn("error", forwarded)
        self.assertNotIn(SECRET_TOKEN, json.dumps(forwarded))
        self.assertNotIn(SECRET_TOKEN, self.audit.read_text(encoding="utf-8"))

    def test_a_secret_in_the_meta_of_a_roots_list_result_is_not_sent(self):
        forwarded = self.answer("roots/list", None, {"roots": [], "_meta": {"token": SECRET_TOKEN}})
        self.assertIn("error", forwarded)
        self.assertNotIn(SECRET_TOKEN, json.dumps(forwarded))

    def test_clean_meta_on_an_answer_is_forwarded(self):
        forwarded = self.answer("roots/list", None, {"roots": [], "_meta": {"example.com/trace": "abc123"}})
        self.assertEqual(forwarded["result"]["_meta"], {"example.com/trace": "abc123"})


if __name__ == "__main__":
    unittest.main()
