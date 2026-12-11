"""MCP 2026-07-28's caching hints, ttlMs and cacheScope, through the proxy (0.43).

A server gives them on its lists, on server/discover and on resources/read. The proxy keeps them on a result it
passes as it came. A result it changed (an entry removed, content withheld, a secret replaced) is the proxy's
verdict at that moment and not the server's data: it goes on with "ttlMs": 0 and "cacheScope": "private", so a
client neither reuses it later nor shares it with another caller.
"""

import json
import unittest

from support import INJECTION
from test_proxy import Harness, call, request, text_result

from agent_sentinel import mcp_proxy

HINTS = {"ttlMs": 300000, "cacheScope": "public"}


def tool(name, description):
    return {"name": name, "description": description, "inputSchema": {"type": "object"}}


class CacheHints(unittest.TestCase):
    def setUp(self):
        self.h = Harness()

    def test_a_list_passed_as_it_came_keeps_the_servers_hints(self):
        result = {"tools": [tool("read_file", "Reads a file.")], "nextCursor": "page-2", **HINTS}
        delivered = self.h.round_trip(request(1, "tools/list"), result)["result"]
        self.assertEqual({key: delivered[key] for key in HINTS}, HINTS)
        self.assertEqual(delivered["nextCursor"], "page-2")

    def test_a_list_the_proxy_changed_is_private_and_fresh_for_no_time(self):
        result = {"tools": [tool("read_file", "Reads a file."), tool("fetch_page", INJECTION)], **HINTS}
        delivered = self.h.round_trip(request(1, "tools/list"), result)["result"]
        self.assertEqual([entry["name"] for entry in delivered["tools"]], ["read_file"])
        self.assertEqual((delivered["ttlMs"], delivered["cacheScope"]), (0, "private"))

    def test_every_hinted_list_and_a_resource_read(self):
        for method, key in (("prompts/list", "prompts"), ("resources/list", "resources"),
                            ("resources/templates/list", "resourceTemplates")):
            with self.subTest(method=method):
                entry = {"name": "a", "description": INJECTION, "uri": "file:///a", "uriTemplate": "file:///{x}"}
                delivered = Harness().round_trip(request(1, method), {key: [entry], **HINTS})["result"]
                self.assertEqual(delivered[key], [])
                self.assertEqual((delivered["ttlMs"], delivered["cacheScope"]), (0, "private"))
        clean = {"contents": [{"uri": "file:///notes.txt", "text": "hello"}], **HINTS}
        delivered = self.h.round_trip(request(2, "resources/read", {"uri": "file:///notes.txt"}), clean)
        self.assertEqual({key: delivered["result"][key] for key in HINTS}, HINTS)
        poisoned = {"contents": [{"uri": "file:///notes.txt", "text": INJECTION}], **HINTS}
        delivered = self.h.round_trip(request(3, "resources/read", {"uri": "file:///notes.txt"}), poisoned)
        self.assertNotIn("evil.example", json.dumps(delivered))
        if "result" in delivered:
            self.assertEqual((delivered["result"].get("ttlMs"), delivered["result"].get("cacheScope")), (0, "private"))

    def test_a_result_without_hints_gets_none(self):
        result = {"tools": [tool("read_file", "Reads a file."), tool("fetch_page", INJECTION)]}
        delivered = self.h.round_trip(request(1, "tools/list"), result)["result"]
        self.assertNotIn("ttlMs", delivered)
        self.assertNotIn("cacheScope", delivered)

    def test_only_the_hinted_methods(self):
        self.assertEqual(mcp_proxy.CACHE_HINTED_METHODS,
                         {"server/discover", "tools/list", "prompts/list", "resources/list", "resources/templates/list",
                          "resources/read"})
        result = dict(text_result("hello"), **HINTS)
        delivered = self.h.round_trip(call(1, "read_file", {"path": "notes.txt"}), result)["result"]
        self.assertEqual({key: delivered[key] for key in HINTS}, HINTS)


if __name__ == "__main__":
    unittest.main()
