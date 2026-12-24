"""`agent-sentinel schema policy`, and the JSON Schema of the policy file that it prints.

The schema is for editors: completion and a warning while a policy is typed.
The loader stays the authority, so the schema must accept every policy the
loader accepts that the project ships (the templates, the packs,
policy.example.json), and it must name exactly the keys the loader takes, so
that a new key cannot be added to one of them alone.

No JSON Schema library is used: SchemaReader below reads the few keywords the
schema uses, and a test holds the schema to that list.
"""

import copy
import json
import re
import unittest

import support  # noqa: F401  (puts the project folder on sys.path)
from cli_support import TempFolderTest, run_cli
from support import ROOT
from agent_sentinel import commands, matchers, packs, policy as policy_module, templates
from agent_sentinel.detector import SEVERITY_ORDER
from agent_sentinel.policy import Policy, PolicyError

SCHEMA_FILE = ROOT / "agent_sentinel" / "policy.schema.json"

# The keywords SchemaReader acts on, and those that only describe.
ACTED_ON = {"$ref", "type", "enum", "const", "properties", "additionalProperties", "required", "propertyNames",
            "items", "minItems", "maxItems", "minLength", "maxLength", "pattern", "minimum", "maximum",
            "exclusiveMinimum", "maxProperties", "anyOf"}
ANNOTATIONS = {"$schema", "$defs", "title", "description"}
_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


class SchemaReader:
    """A small validator for the keywords in ACTED_ON, with local references (#/$defs/NAME) only."""

    def __init__(self, schema):
        self.schema = schema

    def problems(self, value, schema=None, where="the policy"):
        schema = self.schema if schema is None else schema
        found = []
        if "$ref" in schema:
            name = re.fullmatch(r"#/\$defs/(\w+)", schema["$ref"]).group(1)
            found += self.problems(value, self.schema["$defs"][name], where)
        if "anyOf" in schema and all(self.problems(value, option, where) for option in schema["anyOf"]):
            found.append(f"{where}: matches none of anyOf")
        if "type" in schema and not self._is(value, schema["type"]):
            return found + [f"{where}: not of type {schema['type']}"]
        if "enum" in schema and not any(_same(value, choice) for choice in schema["enum"]):
            found.append(f"{where}: {value!r} is not one of {schema['enum']}")
        if "const" in schema and not _same(value, schema["const"]):
            found.append(f"{where}: {value!r} is not {schema['const']!r}")
        if isinstance(value, str):
            found += self._text(value, schema, where)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            found += self._number(value, schema, where)
        if isinstance(value, list):
            found += self._list(value, schema, where)
        if isinstance(value, dict):
            found += self._object(value, schema, where)
        return found

    @staticmethod
    def _is(value, kind):
        if kind == "integer":
            return isinstance(value, int) and not isinstance(value, bool)
        if kind == "number":
            return isinstance(value, (int, float)) and not isinstance(value, bool)
        return isinstance(value, _TYPES[kind])

    @staticmethod
    def _text(value, schema, where):
        found = []
        if len(value) < schema.get("minLength", 0) or len(value) > schema.get("maxLength", len(value)):
            found.append(f"{where}: length {len(value)} out of bounds")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            found.append(f"{where}: {value!r} does not match {schema['pattern']}")
        return found

    @staticmethod
    def _number(value, schema, where):
        if "minimum" in schema and value < schema["minimum"] or "maximum" in schema and value > schema["maximum"]:
            return [f"{where}: {value} out of bounds"]
        if "exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]:
            return [f"{where}: {value} out of bounds"]
        return []

    def _list(self, value, schema, where):
        found = []
        if len(value) < schema.get("minItems", 0) or len(value) > schema.get("maxItems", len(value)):
            found.append(f"{where}: {len(value)} items out of bounds")
        if "items" in schema:
            for index, item in enumerate(value):
                found += self.problems(item, schema["items"], f"{where}[{index}]")
        return found

    def _object(self, value, schema, where):
        found = [f"{where}: needs {key!r}" for key in schema.get("required", ()) if key not in value]
        if len(value) > schema.get("maxProperties", len(value)):
            found.append(f"{where}: too many keys")
        properties = schema.get("properties", {})
        for key, item in value.items():
            if "propertyNames" in schema:
                found += self.problems(key, schema["propertyNames"], f"{where}: the key {key!r}")
            if key in properties:
                found += self.problems(item, properties[key], f"{where}.{key}")
            elif schema.get("additionalProperties") is False:
                found.append(f"{where}: unknown key {key!r}")
            elif isinstance(schema.get("additionalProperties"), dict):
                found += self.problems(item, schema["additionalProperties"], f"{where}.{key}")
        return found


def _same(one, other):
    """JSON equality: true is not 1."""
    return type(one) is type(other) and one == other


def shipped_schema():
    return json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))


def shipped_policies():
    """Every policy the project ships, by a name for the subTest: the templates, each pack, the example."""
    found = {f"template {name}": templates.template(name) for name in templates.TEMPLATES}
    for name, pack in packs.PACKS.items():
        for template in pack.templates:
            policy = templates.template(template)
            packs.add_to(policy, template, [name])
            found[f"pack {name} with {template}"] = policy
    found["policy.example.json"] = json.loads((ROOT / "policy.example.json").read_text(encoding="utf-8"))
    return found


class TheCommand(TempFolderTest):
    def test_schema_policy_prints_the_schema_the_package_ships(self):
        code, out, err = run_cli("schema", "policy")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out), shipped_schema())
        self.assertEqual(json.loads(out)["$schema"], "https://json-schema.org/draft/2020-12/schema")

    def test_a_schema_of_something_else_is_a_usage_error(self):
        code, out, err = run_cli("schema", "pins")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("invalid choice", err)
        self.assertEqual(run_cli("schema")[0], 2)

    def test_a_policy_that_names_the_schema_loads_and_validates(self):
        path = self.write("policy.json", {"$schema": "./policy.schema.json", "default": "block",
                                          "tools": {"read_file": "allow"}})
        code, out, err = run_cli("validate", path)
        self.assertEqual((code, err), (0, ""), out)
        self.assertNotIn("$schema", out)  # it decides nothing, so the summary does not name it


class TheSchemaFollowsTheLoader(unittest.TestCase):
    """The keys of every object of the schema are the keys the loader takes there, and its choices the same."""

    @classmethod
    def setUpClass(cls):
        cls.schema = shipped_schema()
        cls.defs = cls.schema["$defs"]

    def keys(self, part):
        return sorted(part["properties"])

    def test_the_top_level_and_each_section_have_the_loaders_keys(self):
        top = self.schema["properties"]
        pairs = {
            "the top level": (self.schema, policy_module._TOP_LEVEL_KEYS),
            "injection": (top["injection"], policy_module._INJECTION_KEYS),
            "secrets": (top["secrets"], policy_module._SECRETS_KEYS),
            "limits": (top["limits"], policy_module._LIMITS_KEYS),
            "approvals": (top["approvals"], policy_module._APPROVALS_KEYS),
            "hook": (top["hook"], policy_module._HOOK_KEYS),
            "a tool rule": (self.defs["toolRule"], policy_module._TOOL_RULE_KEYS),
            "a command section": (self.defs["command"], policy_module._COMMAND_KEYS),
            "a flow": (self.defs["flow"], policy_module._FLOW_KEYS),
            "a max_distinct entry": (self.defs["distinctLimits"]["items"], policy_module._DISTINCT_KEYS),
            "a secret format": (self.defs["secretFormat"], policy_module._SECRET_PATTERN_KEYS),
            "schema_checks": (self.defs["schemaChecks"], tuple(policy_module.SCHEMA_CHECK_CHOICES)),
        }
        for name, (part, loader_keys) in pairs.items():
            with self.subTest(part=name):
                self.assertEqual(self.keys(part), sorted(loader_keys))
                self.assertIs(part["additionalProperties"], False)

    def test_an_argument_entry_has_the_matchers_keys_less_those_the_loader_refuses_on_its_side(self):
        # The loader takes matchers.ENTRY_KEYS on both sides and then refuses these, with a message of its own.
        refused_in_deny_args = {"optional", "schemes", "paths"}  # "paths": allow_args only, after 0.72
        refused_in_allow_args = {"action", "contains", "or_above"}
        self.assertEqual(self.keys(self.defs["denyEntry"]), sorted(set(matchers.ENTRY_KEYS) - refused_in_deny_args))
        self.assertEqual(self.keys(self.defs["allowEntry"]), sorted(set(matchers.ENTRY_KEYS) - refused_in_allow_args))
        for side, refused in (("deny_args", refused_in_deny_args), ("allow_args", refused_in_allow_args)):
            for key in refused:
                with self.subTest(side=side, key=key):
                    entry = {"arg": "path", "pattern": "x", key: True}
                    with self.assertRaises(PolicyError):
                        Policy.from_dict({"tools": {"t": {"action": "allow", side: [entry]}}})

    def test_the_choices_are_the_loaders(self):
        top = self.schema["properties"]
        self.assertEqual(self.defs["action"]["enum"], list(policy_module.ACTIONS))
        self.assertEqual(self.defs["commandClass"]["enum"], list(commands.CLASSES))
        self.assertEqual(self.defs["shell"]["enum"], list(commands.SHELLS))
        self.assertEqual(self.defs["denyEntry"]["properties"]["type"]["enum"], list(matchers.TYPES))
        self.assertEqual(self.defs["allowEntry"]["properties"]["type"]["enum"], list(matchers.TYPES))
        self.assertEqual(self.defs["secretFormat"]["properties"]["charset"]["enum"],
                         list(policy_module.SECRET_CHARSETS))
        self.assertEqual(self.defs["severityOrNull"]["enum"], [*SEVERITY_ORDER, None])
        self.assertEqual(top["secrets"]["properties"]["in_results"]["enum"], list(policy_module.SECRETS_IN_RESULTS))
        self.assertEqual(top["hook"]["properties"]["config_changes"]["enum"], list(policy_module.CONFIG_CHANGES))
        self.assertEqual(top["hook"]["properties"]["policy_changes"]["enum"], list(policy_module.POLICY_CHANGES))
        self.assertEqual(self.defs["flow"]["properties"]["user_values"]["enum"], list(policy_module.USER_VALUES_MODES))
        for key, choices in policy_module.SCHEMA_CHECK_CHOICES.items():
            self.assertEqual(self.defs["schemaChecks"]["properties"][key]["enum"], list(choices))

    def test_the_schema_uses_only_the_keywords_the_reader_here_knows(self):
        def walk(part, where):
            if isinstance(part, dict):
                unknown = set(part) - ACTED_ON - ANNOTATIONS
                # In "properties" and "$defs" the keys are names, not keywords.
                if where.endswith((".properties", ".$defs")):
                    unknown = set()
                self.assertEqual(unknown, set(), where)
                for key, item in part.items():
                    walk(item, f"{where}.{key}")
            elif isinstance(part, list):
                for index, item in enumerate(part):
                    walk(item, f"{where}[{index}]")
        walk(self.schema, "schema")


class TheSchemaAcceptsWhatTheLoaderAccepts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reader = SchemaReader(shipped_schema())

    def test_every_policy_the_project_ships_is_valid_against_the_schema(self):
        policies = shipped_policies()
        self.assertGreater(len(policies), 15)
        for name, policy in policies.items():
            with self.subTest(policy=name):
                Policy.from_dict(policy)  # the loader takes it
                self.assertEqual(self.reader.problems(policy), [])

    def test_a_policy_with_every_section_is_valid_against_the_schema(self):
        policy = {
            "$schema": "./policy.schema.json", "default": "ask",
            "deny_args": [{"arg": "*", "contains": "rm -rf", "action": "ask"}],
            "tools": {
                "read_file": {"action": "allow", "allow_args": [{"arg": "path", "type": "path", "roots": ["~/work"]}],
                              "other_args": "block", "labels": ["private"], "max_calls_per_minute": 30,
                              "max_calls_per_session": 100, "max_distinct": [{"arg": "path", "max": 50}],
                              "schema_checks": {"arguments": "enforce"}, "sources": ["user"]},
                "Bash": {"action": "allow", "command": {"arg": "command", "shell": "bash",
                                                        "deny_classes": ["install"], "ask_classes": ["network"],
                                                        "allow_programs": ["git push"],
                                                        "labels_by_class": {"network": ["sink"]},
                                                        "unreadable": "block"}},
                "fetch": {"action": "allow", "allow_args": [{"arg": "url", "type": "url", "hosts": ["example.com"],
                                                            "schemes": ["https"], "max_query_chars": 100}]},
                "delete_*": "block",
            },
            "server_requests": {"sampling/createMessage": "block"},
            "client_requests": {"completion/complete": "block"},
            "injection": {"block_severity": "medium", "warn_severity": "low", "mark_at": None, "mark": "untrusted"},
            "secrets": {"in_arguments": "block", "in_results": "redact", "known_values_from_env": ["API_TOKEN"],
                        "known_values_ignore_case": ["API_TOKEN"], "canaries": ["canary-1234567890"],
                        "patterns": [{"name": "Acme key", "prefix": "acme_", "charset": "alnum", "min_len": 16,
                                      "max_len": 40}]},
            "limits": {"max_calls_per_minute": 60, "max_calls_per_session": 500,
                       "max_distinct": [{"arg": "to", "max": 5}], "max_sink_bytes_per_session": 100000,
                       "max_identical_calls": 3, "call_timeout_seconds": 2.5},
            "flows": [{"after": ["untrusted"], "then": "sink", "action": "block",
                       "unless_args": [{"arg": "to", "one_of": ["me@example.com"]}], "other_args": "allow",
                       "args_from_marked": ["to"]}],
            "classify_by_annotations": False, "hide_blocked_tools": True, "require_labels": False,
            "server_labels": {"web": ["untrusted"]},
            "approvals": {"refusal_window_seconds": 60, "max_refusals_per_tool": 2},
            "hook": {"config_changes": "block", "treat_auto_as_non_prompting": True, "policy_changes": "audit",
                     "mcp_prompts": {"*": "block"}},
            "schema_checks": {"arguments": "warn", "results": "off", "undeclared_args": "block",
                              "remote_refs": "quarantine"},
        }
        Policy.from_dict(policy)
        self.assertEqual(self.reader.problems(policy), [])

    def test_a_misspelt_key_in_any_object_is_refused_by_the_schema_and_by_the_loader(self):
        base = {"tools": {"t": {"action": "allow", "command": {}, "deny_args": [{"arg": "a", "pattern": "x"}],
                                "allow_args": [{"arg": "b", "pattern": "y"}],
                                "max_distinct": [{"arg": "c", "max": 1}]}},
                "flows": [{"after": ["untrusted"], "action": "block"}], "injection": {}, "secrets": {"patterns": [
                    {"name": "k", "prefix": "kk_", "charset": "hex", "min_len": 8, "max_len": 9}]},
                "limits": {}, "approvals": {}, "hook": {}, "schema_checks": {}}
        places = [(), ("tools", "t"), ("tools", "t", "command"), ("tools", "t", "deny_args", 0),
                  ("tools", "t", "allow_args", 0), ("tools", "t", "max_distinct", 0), ("flows", 0), ("injection",),
                  ("secrets",), ("secrets", "patterns", 0), ("limits",), ("approvals",), ("hook",), ("schema_checks",)]
        Policy.from_dict(base)
        self.assertEqual(self.reader.problems(base), [])
        for place in places:
            with self.subTest(place=place):
                policy = copy.deepcopy(base)
                part = policy
                for step in place:
                    part = part[step]
                part["no_such_key"] = 1
                self.assertTrue(self.reader.problems(policy))
                with self.assertRaises(PolicyError):
                    Policy.from_dict(policy)

    def test_values_of_the_wrong_kind_are_refused_by_both(self):
        for policy in ({"default": "maybe"}, {"tools": {"t": "permit"}}, {"tools": {"t": {"labels": []}}},
                       {"hide_blocked_tools": "yes"}, {"injection": {"block_severity": "critical"}},
                       {"limits": {"max_calls_per_minute": 0}}, {"$schema": 5},
                       {"tools": {"t": {"action": "allow", "command": {"deny_classes": ["netwrok"]}}}}):
            with self.subTest(policy=policy):
                self.assertTrue(self.reader.problems(policy))
                with self.assertRaises(PolicyError):
                    Policy.from_dict(policy)


if __name__ == "__main__":
    unittest.main()
