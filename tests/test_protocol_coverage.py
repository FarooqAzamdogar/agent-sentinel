"""The MCP protocol coverage table (mcp_protocol.COVERAGE) stays in step with the proxy's code.

The table is written by hand for the documentation. These tests make sure
that every method the proxy's code treats in a way of its own has a row:
the names it keeps in constants, and every method name written in its source.

The closed method table (mcp_protocol.METHODS) is held to three things: the
methods of the 2026-07-28 schema as the specification lists them, written
out here a second time; the coverage table; and what a Proxy really does
with each method, from each side, in each era.
"""

import ast
import re
import unittest
from pathlib import Path
from unittest import mock

import support  # noqa: F401  (puts the project folder on sys.path)
from test_proxy import Harness, initialize, request
from agent_sentinel import Firewall, Policy, elicitation, mcp_protocol, mcp_proxy
from agent_sentinel.mcp_protocol import COVERAGE, HANDLINGS
from agent_sentinel.policy import PROMPTS_GET

PACKAGE = Path(mcp_proxy.__file__).parent
# The modules whose code decides what happens to a message.
PROXY_MODULES = ("mcp_proxy.py", "mcp_protocol.py", "elicitation.py", "approvers.py")
# The first part of an MCP method name; anything else with a "/" (a MIME type such as image/png) is not a method.
MCP_NAMESPACES = ("tools", "resources", "prompts", "completion", "logging", "sampling", "elicitation", "roots",
                  "notifications", "tasks", "server", "subscriptions")
METHOD = re.compile(r"(?:%s)/[A-Za-z_/*]+" % "|".join(MCP_NAMESPACES))

# The 21 methods of the 2026-07-28 schema (schema/2026-07-28/schema.ts), by what they are. Written out
# here apart from mcp_protocol.METHODS: when a revision adds or drops a method, this list is changed from
# the schema, and the tests below fail until the table, the coverage table and the proxy follow.
MODERN_CLIENT_REQUESTS = {
    "server/discover", "tools/list", "tools/call", "prompts/list", "prompts/get", "resources/list",
    "resources/templates/list", "resources/read", "completion/complete", "subscriptions/listen",
}
MODERN_INPUT_REQUESTS = {"elicitation/create", "sampling/createMessage", "roots/list"}
MODERN_NOTIFICATIONS = {
    "notifications/cancelled", "notifications/progress", "notifications/message", "notifications/tools/list_changed",
    "notifications/prompts/list_changed", "notifications/resources/list_changed", "notifications/resources/updated",
    "notifications/subscriptions/acknowledged",
}
# What 2026-07-28 removed from the revisions before it (its changelog); tasks left the core as well.
REMOVED_IN_MODERN = {
    "initialize", "notifications/initialized", "ping", "logging/setLevel", "resources/subscribe",
    "resources/unsubscribe", "notifications/roots/list_changed", "notifications/elicitation/complete",
}
ADDED_IN_MODERN = {"server/discover", "subscriptions/listen", "notifications/subscriptions/acknowledged"}
# What the official extensions put on the wire. The proxy implements none of them.
EXTENSION_METHODS = {
    "skills/list", "skills/get", "resources/directory/read", "events/list", "events/poll", "events/stream",
    "events/subscribe", "notifications/events/list_changed", "tasks/get", "tasks/update", "tasks/cancel",
    "notifications/tasks", "ui/initialize",
}
SENDERS = (mcp_protocol.CLIENT, mcp_protocol.SERVER)
MODERN_VERSION = mcp_protocol.MODERN_VERSIONS[0]


def rows():
    return {row.message for row in COVERAGE}


def methods_named_in_the_source():
    """Every string constant in the proxy's modules that is an MCP method name."""
    found = set()
    for name in PROXY_MODULES:
        tree = ast.parse((PACKAGE / name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and METHOD.fullmatch(node.value):
                found.add(node.value)
    return found


class TheCoverageTable(unittest.TestCase):
    def test_every_method_the_proxy_keeps_in_a_constant_has_a_row(self):
        constants = {
            *mcp_proxy._LIST_ITEMS_KEY, *mcp_proxy._RESOURCE_METHODS, PROMPTS_GET, mcp_proxy.COMPLETION_COMPLETE,
            mcp_protocol.INITIALIZE, mcp_protocol.SERVER_DISCOVER, mcp_protocol.SUBSCRIPTIONS_LISTEN,
            mcp_protocol.TASKS_METHOD_PREFIX + "*", *mcp_protocol.INPUT_METHODS, *mcp_protocol.INPUT_REQUEST_METHODS,
            *mcp_protocol.CAPABILITY_METHODS.values(), elicitation.ELICITATION_CREATE, "notifications/cancelled",
        }
        self.assertEqual(sorted(constants - rows()), [])

    def test_every_method_named_in_the_proxys_source_has_a_row(self):
        named = methods_named_in_the_source()
        self.assertIn("tools/call", named)  # the search works
        # "tasks/" is how the proxy matches every tasks method; the table writes it "tasks/*".
        named = {"tasks/*" if name == mcp_protocol.TASKS_METHOD_PREFIX else name for name in named}
        self.assertEqual(sorted(named - rows()), [])

    def test_each_row_is_complete(self):
        for row in COVERAGE:
            with self.subTest(message=row.message):
                self.assertIn(row.sender, ("client", "server", "proxy"))
                self.assertTrue(row.handling)
                self.assertTrue(set(row.handling) <= set(HANDLINGS), row.handling)
                self.assertTrue(row.revisions)
                self.assertGreater(len(row.detail), 20)

    def test_no_message_has_two_rows_from_one_side(self):
        keys = [(row.message, row.sender) for row in COVERAGE]
        self.assertEqual(len(keys), len(set(keys)))

    def test_both_eras_are_covered(self):
        revisions = {row.revisions for row in COVERAGE}
        self.assertIn(mcp_protocol.LEGACY_ONLY, revisions)
        self.assertIn(mcp_protocol.MODERN_ONLY, revisions)
        self.assertIn(mcp_protocol.ALL_REVISIONS, revisions)

    def test_what_is_always_refused_says_so(self):
        refused = {row.message for row in COVERAGE if mcp_protocol.REFUSED in row.handling}
        self.assertTrue({"tasks/*", "JSON-RPC batch"} <= refused)


def names(era, sender=None, kind=None):
    """The names of the method table's rows of one era, of one sender and one kind if given."""
    return {
        row.name for row in mcp_protocol.METHODS
        if era in row.eras and sender in (None, row.sender) and kind in (None, row.kind)
    }


class TheMethodTable(unittest.TestCase):
    def test_the_modern_table_is_the_2026_07_28_schema_and_nothing_else(self):
        modern = mcp_protocol.MODERN
        self.assertEqual(names(modern, mcp_protocol.CLIENT, mcp_protocol.REQUEST), MODERN_CLIENT_REQUESTS)
        self.assertEqual(names(modern, kind=mcp_protocol.INPUT_REQUEST), MODERN_INPUT_REQUESTS)
        self.assertEqual(names(modern, kind=mcp_protocol.NOTIFICATION), MODERN_NOTIFICATIONS)
        self.assertEqual(names(modern, mcp_protocol.SERVER, mcp_protocol.REQUEST), set())  # none on stdio
        self.assertEqual(len(names(modern)), 21)
        self.assertEqual(names(modern, kind=mcp_protocol.INPUT_REQUEST), set(mcp_protocol.INPUT_REQUEST_METHODS))

    def test_the_legacy_table_is_the_modern_one_less_what_it_added_plus_what_it_removed(self):
        expected = (names(mcp_protocol.MODERN) - ADDED_IN_MODERN) | REMOVED_IN_MODERN
        self.assertEqual(names(mcp_protocol.LEGACY), expected)
        self.assertEqual(names(mcp_protocol.MODERN) & REMOVED_IN_MODERN, set())

    def test_no_method_of_an_extension_is_in_the_table(self):
        every = names(mcp_protocol.LEGACY) | names(mcp_protocol.MODERN)
        self.assertEqual(every & EXTENSION_METHODS, set())
        self.assertFalse([name for name in every if name.startswith(("tasks/", "skills/", "events/", "ui/"))])

    def test_every_revision_the_proxy_speaks_has_a_table(self):
        self.assertEqual(mcp_protocol.SUPPORTED_VERSIONS, mcp_protocol.LEGACY_VERSIONS + mcp_protocol.MODERN_VERSIONS)
        for era, versions in ((mcp_protocol.LEGACY, mcp_protocol.LEGACY_VERSIONS),
                              (mcp_protocol.MODERN, mcp_protocol.MODERN_VERSIONS)):
            with self.subTest(era=era):
                self.assertTrue(versions)
                self.assertIn(era, mcp_protocol.ERAS)
                self.assertEqual({row.name for row in mcp_protocol.METHODS if era in row.eras}, names(era))
        self.assertEqual(set(mcp_protocol.LEGACY_VERSIONS) & set(mcp_protocol.MODERN_VERSIONS), set())

    def test_no_row_is_there_twice_and_each_is_complete(self):
        keys = [(row.name, row.sender, row.kind) for row in mcp_protocol.METHODS]
        self.assertEqual(len(keys), len(set(keys)))
        for row in mcp_protocol.METHODS:
            with self.subTest(row=row.name):
                self.assertIn(row.sender, SENDERS)
                self.assertIn(row.kind, (mcp_protocol.REQUEST, mcp_protocol.NOTIFICATION, mcp_protocol.INPUT_REQUEST))
                self.assertTrue(row.eras and set(row.eras) <= set(mcp_protocol.ERAS))

    def test_an_input_request_is_never_a_message_of_its_own(self):
        for name in MODERN_INPUT_REQUESTS:
            for is_request in (True, False):
                with self.subTest(name=name, is_request=is_request):
                    self.assertFalse(mcp_protocol.in_method_table(name, mcp_protocol.SERVER, is_request,
                                                                  mcp_protocol.MODERN))


class TheTwoTablesAgree(unittest.TestCase):
    """mcp_protocol.METHODS says what may pass; mcp_protocol.COVERAGE says what then happens to it."""

    ERAS_OF = {mcp_protocol.LEGACY_ONLY: {mcp_protocol.LEGACY}, mcp_protocol.MODERN_ONLY: {mcp_protocol.MODERN},
               mcp_protocol.ALL_REVISIONS: set(mcp_protocol.ERAS)}

    def method_rows(self):
        """The coverage rows that are about one method a peer sends, by (message, sender)."""
        return {(row.message, row.sender): row for row in COVERAGE
                if row.sender in SENDERS and re.fullmatch(r"[A-Za-z]+(/[A-Za-z_]+)*", row.message)}

    def test_every_row_of_the_method_table_has_a_coverage_row(self):
        covered = self.method_rows()
        self.assertIn(("input_required result", mcp_protocol.SERVER), {(row.message, row.sender) for row in COVERAGE})
        for row in mcp_protocol.METHODS:
            if row.kind == mcp_protocol.INPUT_REQUEST and mcp_protocol.LEGACY not in row.eras:
                continue  # the "input_required result" row says what happens to it
            with self.subTest(method=row.name, sender=row.sender):
                self.assertIn((row.name, row.sender), covered)

    def test_every_method_the_coverage_table_names_is_in_the_method_table(self):
        in_table = {(row.name, row.sender) for row in mcp_protocol.METHODS}
        for (message, sender), row in self.method_rows().items():
            with self.subTest(message=message, sender=sender):
                self.assertIn((message, sender), in_table)

    def test_the_two_tables_give_a_method_the_same_eras(self):
        eras = {}
        for row in mcp_protocol.METHODS:
            if row.kind != mcp_protocol.INPUT_REQUEST:
                eras.setdefault((row.name, row.sender), set()).update(row.eras)
        checked = 0
        for key, row in self.method_rows().items():
            if row.revisions in self.ERAS_OF:  # a row that names a narrower range in words is not compared
                checked += 1
                with self.subTest(message=key[0], sender=key[1]):
                    self.assertEqual(self.ERAS_OF[row.revisions], eras[key])
        self.assertGreater(checked, 25)

    def test_what_is_outside_the_table_has_a_row_that_says_refused(self):
        for sender in SENDERS:
            with self.subTest(sender=sender):
                (row,) = [row for row in COVERAGE if row.sender == sender and "outside the method table" in row.message]
                self.assertEqual(row.handling, (mcp_protocol.REFUSED,))
                self.assertIn(mcp_protocol.RULE_METHOD, row.detail)
                self.assertIn("--allow-method", row.detail)


class TheProxyKeepsToTheTable(unittest.TestCase):
    """Every method, as a request and as a notification, from each side, in each era, through a real Proxy.

    What the table does not give that sender in that era never reaches the
    other side; what it does give is never refused for the table's sake.
    """

    POLICY = Policy.from_dict({"default": "allow"})
    CANDIDATES = sorted({row.name for row in mcp_protocol.METHODS} | EXTENSION_METHODS | {"made/up", "x"})

    def session(self, era):
        h = Harness(Firewall(self.POLICY))
        if era == mcp_protocol.LEGACY:
            h.from_client(initialize(1, "2025-11-25"))
        elif era == mcp_protocol.MODERN:
            meta = {mcp_protocol.PROTOCOL_VERSION_KEY: MODERN_VERSION, mcp_protocol.CLIENT_CAPABILITIES_KEY: {}}
            h.from_client(request(1, "tools/list", {"_meta": meta}))
            # Answered, or a tools/call would wait for the list to be checked.
            h.from_server({"jsonrpc": "2.0", "id": 1, "result": {"resultType": "complete", "tools": []}})
        h.sent_to_server()
        h.sent_to_client()
        return h

    def outcome(self, era, sender, method, is_request):
        """(whether the message reached the other side, whether the table refused it)."""
        h = self.session(era)
        message = {"jsonrpc": "2.0", "method": method, "params": {}}
        if is_request:
            message["id"] = 99
        refused = []
        block = h.firewall.block

        def watched(*args, **kwargs):
            if kwargs.get("rule") == mcp_protocol.RULE_METHOD:
                refused.append(args)
            return block(*args, **kwargs)

        with mock.patch.object(h.firewall, "block", watched):
            if sender == mcp_protocol.CLIENT:
                h.from_client(message)
                passed = any(sent.get("method") == method for sent in h.sent_to_server())
            else:
                h.from_server(message)
                passed = any(sent.get("method") == method for sent in h.sent_to_client())
        return passed, bool(refused)

    @staticmethod
    def refused_earlier(era, sender, method, is_request):
        """Whether a check that is stricter than the table answers this message before the table is asked."""
        if method.startswith(mcp_protocol.TASKS_METHOD_PREFIX):
            return True  # tasks are refused under their own reason, in monitor mode too
        if sender == mcp_protocol.CLIENT and method == mcp_protocol.INITIALIZE:
            return True  # sent here without a protocol version, which is refused first; see the test below
        if sender == mcp_protocol.CLIENT:
            return not is_request and method in mcp_proxy._POLICY_METHODS  # a request sent without an id
        return is_request and era == mcp_protocol.MODERN  # a modern server may send no request at all

    def test_the_proxy_and_the_table_agree_on_every_method(self):
        tried = 0
        for era in (mcp_protocol.LEGACY, mcp_protocol.MODERN, None):
            for sender in SENDERS:
                for method in self.CANDIDATES:
                    for is_request in (True, False):
                        tried += 1
                        in_table = mcp_protocol.in_method_table(method, sender, is_request, era)
                        passed, refused = self.outcome(era, sender, method, is_request)
                        with self.subTest(era=era, sender=sender, method=method, is_request=is_request):
                            if in_table:
                                self.assertFalse(refused, "the table has it, and the proxy refused it for the table")
                            else:
                                self.assertFalse(passed, "the table does not have it, and the proxy passed it on")
                            if not in_table and not self.refused_earlier(era, sender, method, is_request):
                                self.assertTrue(refused, "nothing recorded the refusal under the table's rule")
        self.assertGreater(tried, 500)

    def test_an_initialize_is_always_judged_as_the_start_of_a_legacy_session(self):
        # A client that tried 2026-07-28 first falls back to the handshake: the request passes in any session,
        # makes it a legacy one, and the same method as a notification is in no table.
        for era in (mcp_protocol.LEGACY, mcp_protocol.MODERN, None):
            with self.subTest(era=era):
                h = self.session(era)
                h.from_client(initialize(50, "2025-11-25"))
                self.assertEqual([sent["method"] for sent in h.sent_to_server()], ["initialize"])
                h.from_client(request(51, "ping"))  # a legacy method: the session is a legacy one now
                self.assertEqual([sent["method"] for sent in h.sent_to_server()], ["ping"])
                notification = initialize(52, "2025-11-25")
                del notification["id"]
                h.from_client(notification)
                self.assertEqual(h.sent_to_server(), [])

    def test_a_method_the_table_gives_the_client_reaches_the_server(self):
        params = {
            "tools/call": {"name": "read_file", "arguments": {"path": "a.txt"}},
            "resources/read": {"uri": "file:///a.txt"}, "resources/subscribe": {"uri": "file:///a.txt"},
            "prompts/get": {"name": "greet"}, "subscriptions/listen": {"notifications": {}},
            "initialize": {"protocolVersion": "2025-11-25", "capabilities": {}},
        }
        for era in (mcp_protocol.LEGACY, mcp_protocol.MODERN):
            for row in mcp_protocol.METHODS:
                if row.sender != mcp_protocol.CLIENT or era not in row.eras:
                    continue
                with self.subTest(era=era, method=row.name):
                    h = self.session(era)
                    message = {"jsonrpc": "2.0", "method": row.name, "params": params.get(row.name, {"requestId": 7})}
                    if row.kind == mcp_protocol.REQUEST:
                        message["id"] = 99
                    h.from_client(message)
                    self.assertEqual([sent["method"] for sent in h.sent_to_server()], [row.name])


if __name__ == "__main__":
    unittest.main()
