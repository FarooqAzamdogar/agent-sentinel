"""What a folder brings an agent, as a CycloneDX 1.6 bill of materials (`scan-repo --format cyclonedx`).

An inventory, not a verdict: the agent files the scan read (each with its SHA-256), the packages the folder's
MCP servers are started from, and the remote servers it names. Tools that keep bills of materials (a
dependency tracker, a procurement check) take this format, and two bills of one folder can be compared to see
what a change added. Other scanners of agent files write one too (g0's `inventory --cyclonedx` and trustabl's
`--bom-out`, by their README files as a research pass of 2026-12-23 read them).

    from agent_sentinel import cyclonedx, repo_scan

    scan = repo_scan.scan_repository(".")
    print(cyclonedx.dumps(cyclonedx.bom(scan, "my-repository")))

What the document holds, by the CycloneDX 1.6 JSON schema (bom-1.6.schema.json of CycloneDX/specification,
read through that pass, in part as a summary of it): `bomFormat` and `specVersion`, which the schema requires;
a `serialNumber` of the form "urn:uuid:..."; `metadata.tools` in its object form, with this tool as a
component (the list form is deprecated); and `components`, each with the `type` and `name` the schema requires:

  * type "file" for an agent file, a program or a build file the scan read: its path in the folder as the
    name, `hashes` with one entry {"alg": "SHA-256", "content": ...}, and what kind of file it is as the
    property "agent-sentinel:kind";
  * type "library" for a package a server is started from: `name` (and `group`, an npm scope), `version` when
    the entry pins one, and `purl` (pkg:npm/..., pkg:pypi/...), with the servers that use it and the files
    that name them as properties. A package without an exact version has no `version`, and the property
    "agent-sentinel:pinned" says "false";

and `services`, one for each remote server, with its address as scheme, host and port alone: a path, a query
and a name or password written in an address are left out, as they are everywhere else.

The serial number is made from the content (a UUID of version 5 over the components and services), so the same
folder state gives the same number and a changed one another. `metadata.timestamp` is the one part that
differs between two runs on the same state. The findings are not in the document: their counts by level, and
how many files were not read, are properties of `metadata`. Every text goes through `printable`, and the
document is written in ASCII.
"""

from __future__ import annotations

import datetime
import json
import uuid
from typing import Any
from urllib.parse import quote

from . import __version__
from .textutil import printable

SCHEMA = "http://cyclonedx.org/schema/bom-1.6.schema.json"
SPEC_VERSION = "1.6"
TOOL_NAME = "agent-sentinel"
PROPERTY = "agent-sentinel:"
MAX_COMPONENTS = 20_000  # files and packages written; past it the document says how many were left out
MAX_NAME_CHARS = 400
# The purl type of each registry a runner fetches from (launch.PackageRef.ecosystem). A registry without one
# (deno's JSR) is written without a purl, with its name as a property.
PURL_TYPES = {"npm": "npm", "pypi": "pypi"}
_NAMESPACE = uuid.UUID("6f1a6d2e-6a0b-5a4e-9c5d-0d2b7a1f3c11")  # this module's own, for the serial numbers


def purl(ecosystem: str, name: str, version: str | None) -> str | None:
    """The package URL of a registry package ("pkg:npm/%40scope/name@1.2.3"), or None for a registry that has
    no purl type. Each part is percent-encoded, a scope's "@" too, as the purl specification writes npm's."""
    kind = PURL_TYPES.get(ecosystem)
    if kind is None or not name:
        return None
    if kind == "pypi":
        name = name.lower().replace("_", "-")
    path = "/".join(quote(part, safe="") for part in name.split("/"))
    return f"pkg:{kind}/{path}" + (f"@{quote(version, safe='')}" if version else "")


def _text(value: Any, limit: int = MAX_NAME_CHARS) -> str:
    return printable(value if isinstance(value, str) else str(value), limit=limit)


def _properties(pairs: list[tuple[str, str]]) -> list[dict[str, str]]:
    return [{"name": PROPERTY + name, "value": _text(value)} for name, value in pairs]


def bom(scan: Any, folder_name: str, now: datetime.datetime | None = None) -> dict[str, Any]:
    """The bill of materials of one scan (a repo_scan.RepoScan). `folder_name`: what to call the folder."""
    components: list[dict[str, Any]] = []
    for file, kind, digest in scan.files:
        component: dict[str, Any] = {"type": "file", "bom-ref": "file:" + _text(file), "name": _text(file)}
        if digest:
            component["hashes"] = [{"alg": "SHA-256", "content": digest}]
        component["properties"] = _properties([("kind", kind)])
        components.append(component)
    packages: dict[tuple[str, str, str], dict[str, Any]] = {}
    services: list[dict[str, Any]] = []
    for server in getattr(scan, "servers", ()):
        for ecosystem, name, version in server.packages:
            key = (ecosystem, name, version or "")
            found = packages.get(key)
            if found is None:
                address = purl(ecosystem, name, version)
                group, slash, short = name.rpartition("/") if name.startswith("@") else ("", "", name)
                found = {"type": "library", "bom-ref": _text(address or f"{ecosystem}:{name}@{version or ''}"),
                         "name": _text(short if slash else name)}
                if slash:
                    found["group"] = _text(group)
                if version:
                    found["version"] = _text(version, 120)
                if address:
                    found["purl"] = _text(address)
                found["_uses"] = []
                found["_pairs"] = [("registry", ecosystem), ("pinned", "true" if version else "false")]
                packages[key] = found
            found["_uses"].append((server.name, server.file))
        if server.address:
            services.append({"bom-ref": "server:" + _text(f"{server.file}#{server.name}"), "name": _text(server.name),
                             "endpoints": [_text(server.address)],
                             "properties": _properties([("file", server.file), ("kind", "remote MCP server")])})
    for found in packages.values():
        uses = list(dict.fromkeys(found.pop("_uses")))
        pairs = found.pop("_pairs")
        pairs += [("server", name) for name, _ in uses[:20]] + [("file", file) for file in dict.fromkeys(
            file for _, file in uses[:20])]
        found["properties"] = _properties(pairs)
        components.append(found)
    left_out = max(len(components) - MAX_COMPONENTS, 0)
    components = components[:MAX_COMPONENTS]
    counts = {level: 0 for level in ("high", "medium", "low")}
    for finding in scan.findings:
        if not finding.accepted and finding.level in counts:
            counts[finding.level] += 1
    content = json.dumps([components, services], sort_keys=True, ensure_ascii=True)
    when = (now or datetime.datetime.now(datetime.timezone.utc)).astimezone(datetime.timezone.utc)
    document: dict[str, Any] = {
        "$schema": SCHEMA,
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(_NAMESPACE, content)),
        "version": 1,
        "metadata": {
            "timestamp": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": __version__}]},
            "component": {"type": "application", "bom-ref": "folder", "name": _text(folder_name) or "folder"},
            "properties": _properties([
                *((f"findings:{level}", str(count)) for level, count in counts.items()),
                ("not-read", str(scan.not_read_count)),
                *([("components-left-out", str(left_out))] if left_out else []),
            ]),
        },
        "components": components,
    }
    if services:
        document["services"] = services
    return document


def dumps(document: dict[str, Any]) -> str:
    return json.dumps(document, indent=2, ensure_ascii=True)
