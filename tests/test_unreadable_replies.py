"""A reply or request the proxy cannot read is still answered, when its id can be told.

A server reply that is too large or not valid JSON used to be dropped with no
answer, so the client waited for good, and a tools/list left unanswered held
up the client's calls. Now the id is read from the envelope at the line's
start or end, and the request in flight is answered with an error.
"""

import io
import json
import time
import unittest

import support  # noqa: F401  (sets up the import path, and time_limit)
from unittest import mock

from test_proxy import Harness, call, reply, request
from agent_sentinel import mcp_proxy


def big_reply(msg_id, size=5000):
    return json.dumps(reply(msg_id, {"content": [{"type": "text", "text": "x" * size}]})).encode() + b"\n"


class ServerRepliesThatCannotBeRead(unittest.TestCase):
    def setUp(self):
        self.h = Harness(max_message_bytes=2000)
        patcher = mock.patch.object(mcp_proxy, "_warn")
        patcher.start()
        self.addCleanup(patcher.stop)

    def pump_from_server(self, data):
        self.h.proxy.pump_server_to_client(io.BytesIO(data))

    def test_an_oversized_reply_is_answered_with_an_error_for_its_request(self):
        self.h.from_client(call(5, "read_file", {"path": "a.txt"}))
        self.h.sent_to_server()
        self.pump_from_server(big_reply(5))
        (answer,) = self.h.sent_to_client()
        self.assertEqual(answer["id"], 5)
        self.assertIn("error", answer)

    def test_a_late_valid_reply_to_the_same_request_is_then_dropped(self):
        self.h.from_client(call(5, "read_file", {"path": "a.txt"}))
        self.h.sent_to_server()
        self.pump_from_server(big_reply(5) + json.dumps(reply(5, {"content": []})).encode() + b"\n")
        self.assertEqual([m["id"] for m in self.h.sent_to_client()], [5])

    def test_a_reply_written_envelope_last_is_answered_too(self):
        self.h.from_client(call("c6", "read_file", {"path": "a.txt"}))
        self.h.sent_to_server()
        self.h.from_server(b'{"result":{"content":[]}, ,"jsonrpc":"2.0","id":"c6"}')
        (answer,) = self.h.sent_to_client()
        self.assertEqual((answer["id"], answer["error"]["code"]), ("c6", -32000))

    def test_an_oversized_tool_list_does_not_hold_up_the_next_call(self):
        self.h.from_client(request("L2", "tools/list"))
        self.h.sent_to_server()
        self.pump_from_server(json.dumps(reply("L2", {"tools": [{"name": "t" * 3000}]})).encode() + b"\n")
        (answer,) = self.h.sent_to_client()
        self.assertEqual(answer["id"], "L2")
        self.assertIn("error", answer)
        started = time.monotonic()
        self.h.from_client(call(7, "read_file", {"path": "a.txt"}))
        self.assertLess(time.monotonic() - started, support.time_limit(5))
        # The list could not be checked, so no tool of it is vouched for.
        self.assertEqual(self.h.sent_to_server(), [])
        (refused,) = self.h.sent_to_client()
        self.assertTrue(refused["result"]["isError"])

    def test_an_unreadable_server_request_does_not_answer_a_client_request_with_its_id(self):
        self.h.from_client(call(5, "read_file", {"path": "a.txt"}))
        self.h.sent_to_server()
        self.h.from_server(b'{"jsonrpc":"2.0","id":5,"method":"sampling/createMessage","params":{,}}')
        self.h.from_server(b'{"method":"ping","params":{,},"jsonrpc":"2.0","id":5}')
        self.assertEqual(self.h.sent_to_client(), [])
        self.h.from_server(reply(5, {"content": []}))
        self.assertIn("result", self.h.sent_to_client()[0])

    def test_an_id_inside_the_result_is_not_taken_for_the_replys(self):
        self.h.from_client(call(5, "read_file", {"path": "a.txt"}))
        self.h.sent_to_server()
        self.h.from_server(b'{"result":{"a":{"jsonrpc":"2.0","id":5}}')
        self.assertEqual(self.h.sent_to_client(), [])

    def test_an_unreadable_reply_with_no_request_in_flight_is_only_dropped(self):
        self.pump_from_server(big_reply(9))
        self.h.from_server(b'{"jsonrpc":"2.0","id":10,"result":{,}}')
        self.assertEqual(self.h.sent_to_client(), [])


class ClientRequestsThatCannotBeRead(unittest.TestCase):
    def setUp(self):
        self.h = Harness(max_message_bytes=200)
        patcher = mock.patch.object(mcp_proxy, "_warn")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_an_oversized_request_is_answered_as_an_invalid_request(self):
        big = json.dumps(call(1, "read_file", {"path": "a" * 500})).encode() + b"\n"
        self.h.proxy.pump_client_to_server(io.BytesIO(big))
        self.assertEqual(self.h.sent_to_server(), [])
        (answer,) = self.h.sent_to_client()
        self.assertEqual((answer["id"], answer["error"]["code"]), (1, -32600))

    def test_a_request_that_is_not_json_is_answered_as_a_parse_error(self):
        self.h.from_client(b'{"method":"tools/call","params":{"name":"x",},"jsonrpc":"2.0","id":9}')
        (answer,) = self.h.sent_to_client()
        self.assertEqual((answer["id"], answer["error"]["code"]), (9, -32700))

    def test_an_unreadable_client_reply_is_only_dropped(self):
        self.h.from_client(b'{"jsonrpc":"2.0","id":3,"result":{,}}')
        self.assertEqual(self.h.sent_to_client(), [])
        self.assertEqual(self.h.sent_to_server(), [])


if __name__ == "__main__":
    unittest.main()
