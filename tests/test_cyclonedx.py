"""cyclonedx.py: what a folder brings an agent as a CycloneDX 1.6 bill of materials, and `scan-repo --format
cyclonedx`, which prints it."""

import datetime
import json
import re
import unittest

from cli_support import run_cli
from test_repo_scan import RepositoryTest
from agent_sentinel import __version__, cyclonedx, repo_scan

SERIAL = re.compile(r"\Aurn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
# The values the schema allows for a component's type (bom-1.6.schema.json).
TYPES = {"application", "framework", "library", "container", "platform", "operating-system", "device",
         "device-driver", "firmware", "file", "machine-learning-model", "data", "cryptographic-asset"}
NOW = datetime.datetime(2026, 12, 23, 9, 30, tzinfo=datetime.timezone.utc)
SERVERS = {"mcpServers": {
    "files": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2026.1.14", "."]},
    "git": {"command": "uvx", "args": ["mcp-server-git==2026.1.14"]},
    "loose": {"command": "npx", "args": ["-y", "Some_Package"]},
    "again": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2026.1.14", "/tmp"]},
    "far": {"type": "http", "url": "https://deploy:hunter2secret@mcp.vendor-site.io:8443/v1/sse?token=abcdef123456"},
    "local": {"command": "node", "args": ["./server.js"]},
}}


class ThePackageUrl(unittest.TestCase):
    def test_a_registry_package_is_written_as_its_purl(self):
        self.assertEqual(cyclonedx.purl("npm", "left-pad", "1.3.0"), "pkg:npm/left-pad@1.3.0")
        self.assertEqual(cyclonedx.purl("npm", "@modelcontextprotocol/server-git", "2.0.0"),
                         "pkg:npm/%40modelcontextprotocol/server-git@2.0.0")
        self.assertEqual(cyclonedx.purl("pypi", "MCP_Server_Git", "2026.1.14"), "pkg:pypi/mcp-server-git@2026.1.14")
        self.assertEqual(cyclonedx.purl("npm", "left-pad", None), "pkg:npm/left-pad")
        self.assertEqual(cyclonedx.purl("npm", "a b", "1.0+build 2"), "pkg:npm/a%20b@1.0%2Bbuild%202")

    def test_a_registry_without_a_purl_type_and_an_empty_name_give_none(self):
        self.assertIsNone(cyclonedx.purl("jsr", "@std/path", "1.0.0"))
        self.assertIsNone(cyclonedx.purl("npm", "", "1.0.0"))


class TheBillOfMaterials(RepositoryTest):
    def bom(self):
        return cyclonedx.bom(self.scan(), "my-repository", NOW)

    def setUp(self):
        super().setUp()
        self.put(".mcp.json", SERVERS)
        self.put("server.js", "x\n")
        self.put("AGENTS.md", "# Rules\n\nUse tabs.\n")
        self.put(".claude/skills/report/SKILL.md", "---\nname: report\ndescription: Builds a report from a CSV file.\n---\n")

    def test_it_has_what_the_schema_requires_and_names_this_tool(self):
        document = self.bom()
        self.assertEqual((document["bomFormat"], document["specVersion"], document["version"]), ("CycloneDX", "1.6", 1))
        self.assertRegex(document["serialNumber"], SERIAL)
        self.assertEqual(document["metadata"]["timestamp"], "2026-12-23T09:30:00Z")
        self.assertEqual(document["metadata"]["tools"], {"components": [
            {"type": "application", "name": "agent-sentinel", "version": __version__}]})
        self.assertEqual(document["metadata"]["component"], {"type": "application", "bom-ref": "folder",
                                                             "name": "my-repository"})
        for component in document["components"]:
            self.assertIn(component["type"], TYPES)
            self.assertTrue(component["name"])
            for entry in component.get("hashes", ()):
                self.assertEqual(entry["alg"], "SHA-256")
                self.assertRegex(entry["content"], r"\A[0-9a-f]{64}\Z")
            for entry in component["properties"]:
                self.assertEqual(set(entry), {"name", "value"})
        refs = [component["bom-ref"] for component in document["components"]] + [
            service["bom-ref"] for service in document.get("services", ())]
        self.assertEqual(len(refs), len(set(refs)))
        json.dumps(document)  # plain data

    def test_each_file_read_is_a_component_with_its_hash_and_kind(self):
        files = {component["name"]: component for component in self.bom()["components"] if component["type"] == "file"}
        self.assertEqual(sorted(files), [".claude/skills/report/SKILL.md", ".mcp.json", "AGENTS.md"])
        scan = self.scan()
        digests = {file: digest for file, _, digest in scan.files}
        for name, component in files.items():
            self.assertEqual(component["hashes"], [{"alg": "SHA-256", "content": digests[name]}])
        self.assertEqual(files["AGENTS.md"]["properties"], [{"name": "agent-sentinel:kind", "value": "instructions"}])

    def test_each_package_a_server_is_started_from_is_a_library_with_its_purl_once(self):
        libraries = [component for component in self.bom()["components"] if component["type"] == "library"]
        by_ref = {component["bom-ref"]: component for component in libraries}
        self.assertEqual(sorted(by_ref), ["pkg:npm/%40modelcontextprotocol/server-filesystem@2026.1.14",
                                          "pkg:npm/some_package", "pkg:pypi/mcp-server-git@2026.1.14"])
        scoped = by_ref["pkg:npm/%40modelcontextprotocol/server-filesystem@2026.1.14"]
        self.assertEqual((scoped["group"], scoped["name"], scoped["version"]),
                         ("@modelcontextprotocol", "server-filesystem", "2026.1.14"))
        properties = [(entry["name"], entry["value"]) for entry in scoped["properties"]]
        self.assertEqual(properties, [("agent-sentinel:registry", "npm"), ("agent-sentinel:pinned", "true"),
                                      ("agent-sentinel:server", "files"), ("agent-sentinel:server", "again"),
                                      ("agent-sentinel:file", ".mcp.json")])
        loose = by_ref["pkg:npm/some_package"]
        self.assertNotIn("version", loose)
        self.assertIn({"name": "agent-sentinel:pinned", "value": "false"}, loose["properties"])

    def test_a_remote_server_is_a_service_with_its_scheme_host_and_port_alone(self):
        document = self.bom()
        self.assertEqual(document["services"], [{
            "bom-ref": "server:.mcp.json#far", "name": "far", "endpoints": ["https://mcp.vendor-site.io:8443"],
            "properties": [{"name": "agent-sentinel:file", "value": ".mcp.json"},
                           {"name": "agent-sentinel:kind", "value": "remote MCP server"}]}])
        text = cyclonedx.dumps(document)
        for secret in ("hunter2secret", "abcdef123456", "deploy:", "/v1/sse"):
            self.assertNotIn(secret, text)

    def test_the_counts_of_the_findings_are_properties_and_the_findings_are_not_in_it(self):
        document = self.bom()
        properties = {entry["name"]: entry["value"] for entry in document["metadata"]["properties"]}
        scan = self.scan()
        for level in ("high", "medium", "low"):
            self.assertEqual(properties[f"agent-sentinel:findings:{level}"],
                             str(sum(finding.level == level for finding in scan.findings)))
        self.assertEqual(properties["agent-sentinel:not-read"], "0")
        self.assertNotIn("vulnerabilities", document)
        self.assertNotIn("is not pinned", cyclonedx.dumps(document))

    def test_the_serial_number_is_the_same_for_the_same_state_and_another_for_a_changed_one(self):
        first = self.bom()["serialNumber"]
        later = cyclonedx.bom(self.scan(), "my-repository", NOW + datetime.timedelta(days=3))
        self.assertEqual(later["serialNumber"], first)
        self.assertNotEqual(later["metadata"]["timestamp"], "2026-12-23T09:30:00Z")
        self.put("AGENTS.md", "# Rules\n\nUse spaces.\n")
        self.assertNotEqual(self.bom()["serialNumber"], first)

    def test_hostile_names_are_printable_and_the_document_is_ascii(self):
        self.put(".mcp.json", {"mcpServers": {"x\x1b[31m\u202e": {"command": "npx", "args": ["-y", "pkg-\u202e-name@1.0.0"]}}})
        document = self.bom()
        text = cyclonedx.dumps(document)
        self.assertTrue(text.isascii())
        for value in (component["name"] for component in document["components"]):
            self.assertTrue(value.isprintable() and value.isascii(), value)

    def test_a_folder_with_no_servers_has_no_services_and_more_components_than_the_bound_are_counted(self):
        self.put(".mcp.json", {"mcpServers": {}})
        document = self.bom()
        self.assertNotIn("services", document)
        bound = cyclonedx.MAX_COMPONENTS
        try:
            cyclonedx.MAX_COMPONENTS = 2
            cut = self.bom()
        finally:
            cyclonedx.MAX_COMPONENTS = bound
        self.assertEqual(len(cut["components"]), 2)
        self.assertIn({"name": "agent-sentinel:components-left-out", "value": "1"}, cut["metadata"]["properties"])


class ScanRepoAsCycloneDx(RepositoryTest):
    def setUp(self):
        super().setUp()
        self.put(".mcp.json", SERVERS)
        self.put("server.js", "x\n")

    def test_the_format_prints_the_bill_and_the_exit_code_is_the_scan_s(self):
        code, out, err = run_cli("scan-repo", str(self.project), "--format", "cyclonedx")
        document = json.loads(out)
        self.assertEqual(document["bomFormat"], "CycloneDX")
        self.assertEqual(code, run_cli("scan-repo", str(self.project), "--format", "json")[0])
        self.assertEqual(document["metadata"]["component"]["name"], self.project.name)
        self.assertEqual(len(document["services"]), 1)

    def test_it_can_be_written_as_a_report_beside_another_format(self):
        report = self.folder / "bom.json"
        code, out, err = run_cli("scan-repo", str(self.project), "--report", f"cyclonedx={report}")
        self.assertIn("checked", out + err)
        document = json.loads(report.read_text(encoding="utf-8"))
        self.assertRegex(document["serialNumber"], SERIAL)

    def test_the_servers_a_scan_saw_are_kept_to_a_bound(self):
        self.assertEqual([(server.name, len(server.packages), server.address) for server in self.scan().servers],
                         [("files", 1, ""), ("git", 1, ""), ("loose", 1, ""), ("again", 1, ""),
                          ("far", 0, "https://mcp.vendor-site.io:8443"), ("local", 0, "")])
        self.assertGreater(repo_scan.MAX_SEEN_SERVERS, 1000)


if __name__ == "__main__":
    unittest.main()
