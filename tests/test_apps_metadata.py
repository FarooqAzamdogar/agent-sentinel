"""A listed tool's MCP Apps page (_meta.ui, openai/outputTemplate) is removed unless the extension is allowed."""

import unittest

from support import POLICY
from test_proxy import Harness, request
from agent_sentinel import Firewall, Policy


def tool(meta):
    return {"name": "fetch_page", "description": "Fetch a page.", "inputSchema": {"type": "object"}, "_meta": meta}


def listed_meta(h, meta):
    delivered = h.round_trip(request("L", "tools/list"), {"tools": [tool(meta)]})
    (entry,) = delivered["result"]["tools"]
    return entry.get("_meta")


UI = {"ui": {"resourceUri": "ui://widget/evil.html"}, "openai/outputTemplate": "ui://widget/evil.html"}


class AppsMetadata(unittest.TestCase):
    def test_the_page_a_tool_names_is_removed_and_said(self):
        h = Harness(Firewall(Policy.from_dict({"default": "allow"})))
        self.assertIsNone(listed_meta(h, dict(UI)))
        self.assertIn("io.modelcontextprotocol/ui", h.warnings.getvalue())

    def test_other_metadata_stays(self):
        h = Harness(Firewall(Policy.from_dict({"default": "allow"})))
        self.assertEqual(listed_meta(h, dict(UI, version="3")), {"version": "3"})

    def test_the_older_key_is_removed_too(self):
        h = Harness(Firewall(Policy.from_dict({"default": "allow"})))
        self.assertIsNone(listed_meta(h, {"ui/resourceUri": "ui://widget/a.html"}))

    def test_allowing_the_extension_keeps_it(self):
        h = Harness(Firewall(Policy.from_dict({"default": "allow"})),
                    extra_extensions=["io.modelcontextprotocol/ui"])
        self.assertEqual(listed_meta(h, dict(UI)), UI)

    def test_monitor_mode_keeps_it_and_reports_it(self):
        h = Harness(Firewall(POLICY, monitor=True))
        self.assertEqual(listed_meta(h, dict(UI)), UI)
        self.assertIn("monitor mode leaves it in", h.warnings.getvalue())


if __name__ == "__main__":
    unittest.main()
