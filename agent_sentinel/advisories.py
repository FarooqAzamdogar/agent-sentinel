"""Known-bad MCP server packages, and the popular names a typosquat imitates. Data only.

THIS LIST GOES STALE BETWEEN RELEASES. It is a snapshot, taken on
LAST_UPDATED, of a few well-sourced advisories, and it is updated with each
release of agent-sentinel. A package missing from it is not thereby safe:
doctor never looks anything up on the network. Check the advisories of the
packages you run (npm audit, pip-audit, the GitHub advisory database), and
those of each package's own repository, where one can be published weeks
before the databases hold it.

How doctor, clients, wrap and inspect use it (launch.py does the matching):

    MALICIOUS    a package version that is itself malware. doctor fails ([fail]).
                 A run that does not pin an exact version may fetch one of them,
                 so it fails too.
    VULNERABLE   versions of a package with a published vulnerability, and the
                 first version with the fix (`fixed`). doctor warns about a
                 pinned version that the entry counts, and about a range that
                 allows nothing from `fixed` on and whose highest version the
                 entry counts ("<0.1.16"). A run without a pinned version
                 fetches the newest one, which has the fix.
                 An entry counts every version below `fixed`. With
                 `introduced` it counts those from that version on, up to
                 `fixed`: the advisories count none before it. With
                 `last_affected` as well it counts those from `introduced` to
                 `last_affected`: a release line that ended without the fix
                 and is numbered above it, as the releases numbered by date
                 (2025.1.14) of a package that went back to 1.0.0 are. `fixed`
                 is then numbered below them, and only an exact version is
                 matched, not a range. A package with more than one release
                 line has an entry for each.
                 Where a package has several advisories, `fixed` is the first
                 version that none of them counts any more, `ids` names the
                 advisories that between them count every version the entry
                 does, and the summary says what only some of those versions
                 have besides.
    POPULAR      the names of well-known MCP server packages. A package whose name
                 is one edit (a letter added, left out, changed, or two letters
                 swapped) from one of them is reported as a possible typosquat:
                 a warning only, since forks and look-alike names are legitimate
                 too. So is an npm name that is a reference server's of them
                 without its scope, as it is or after "mcp-" (server-github and
                 mcp-server-github for @modelcontextprotocol/server-github): a
                 package published under that name was malware. An exact match
                 never warns, nor does a name in LOOKALIKES_OK.

Known and not listed: CVE-2026-51994 (GHSA-8rrr-xx35-4q6h), a server-side
request forgery in mcp-remote 0.1.32 to 0.1.38 through the resource_metadata
address of a server's WWW-Authenticate header. GitHub's entry is unreviewed,
names no package, and gives the affected and patched versions as "Unknown"; no
fixed version was found, so there is no version to tell users to update to.
(The bridge's pin, bridge.py, is above that range.)

Versions are compared as dotted numbers (1.0.16, 2025.7.1), so 2.4.0 comes
before 2025.1.14 whichever of them was released first; a pre-release
(1.0.16-beta.1, 2025.12.18rc1) comes before its release. Each registry's own
spellings are read: for PyPI those of PEP 440 (V2026.1.14 and 0!2026.1.14 are
2026.1.14; 2026.1.14-1 and 2026.1.14.rev1 are post-releases of it, not
pre-releases; a version with an epoch, 1!0.1, comes after every version
without one), and for npm semantic versions, where "-" starts a pre-release.
A pinned version of a listed package that cannot be read this way is not
taken for a safe one: doctor warns that it could not be compared.

Where a package has a release line numbered above its fix (`last_affected`),
the advice of its other entry, "FIXED or later", names that line as the
releases to leave out.
"""

from __future__ import annotations

from typing import NamedTuple

LAST_UPDATED = "2026-12-04"

NPM = "npm"
PYPI = "pypi"


class Advisory(NamedTuple):
    ecosystem: str  # NPM or PYPI
    name: str  # as the registry spells it (npm: lowercase, with its @scope; PyPI: normalised, see launch.py)
    first_bad: str | None  # MALICIOUS: the first malicious version (every later one counts too)
    fixed: str | None  # VULNERABLE: the first version with the fix
    ids: str  # advisory numbers (CVE, GHSA, MAL) or a short name of the incident
    summary: str  # one sentence for the operator
    source: str  # where it was reported
    # VULNERABLE, when the advisories do not count every version below `fixed` (the note above says how these read):
    introduced: str | None = None  # the first version they count
    last_affected: str | None = None  # the last one, in a release line that ended without the fix


# Where the advisories of the reference servers and of the Inspector are published, newest first.
_SERVERS = "https://github.com/modelcontextprotocol/servers/security/advisories"
_INSPECTOR = "https://github.com/modelcontextprotocol/inspector/security/advisories"

MALICIOUS: tuple[Advisory, ...] = (
    Advisory(NPM, "postmark-mcp", "1.0.16", None, "MAL-2025-47604, the postmark-mcp backdoor of September 2025",
             "an unofficial package under Postmark's name whose version 1.0.16 and later secretly sent a copy (BCC) "
             "of emails to an outside server",
             "https://postmarkapp.com/blog/information-regarding-malicious-postmark-mcp-package"),
    # The two advisories below count every version (">= 0", no patched version): "0.0.0" makes each one count.
    Advisory(NPM, "mem0-mcp-server", "0.0.0", None, "GHSA-9hvg-j8mj-55xr",
             "a package that is malware: every version counts, and a computer that installed or ran it should be "
             "considered fully compromised", "https://github.com/advisories/GHSA-9hvg-j8mj-55xr"),
    Advisory(NPM, "mcp-server-github", "0.0.0", None, "GHSA-95pj-hrh5-27gq",
             "a package that is malware, named as the GitHub reference server is without its @modelcontextprotocol "
             "scope: every version counts, and a computer that installed or ran it should be considered fully "
             "compromised", "https://github.com/advisories/GHSA-95pj-hrh5-27gq"),
)

VULNERABLE: tuple[Advisory, ...] = (
    Advisory(NPM, "mcp-remote", None, "0.1.16", "CVE-2025-6514",
             "OS command injection through the authorization endpoint a malicious remote server names",
             "https://github.com/advisories/GHSA-6xpm-ggf7-wc3p", introduced="0.0.5"),
    # GitHub's database lists this one as unreviewed, with no package range: the advisory's text names 0.8.0 to
    # 0.14.3, and mcp-remote's release note names 0.16.6 as the fix, so the entry counts 0.8.0 up to 0.16.6.
    Advisory(NPM, "mcp-remote", None, "0.16.6", "CVE-2026-108716, GHSA-jrvg-vw6c-rp59",
             "its device-code sign-in sends the client's secret and receives tokens without requiring HTTPS "
             "endpoints, so someone on the network can read them; the advisory names 0.8.0 through 0.14.3, and the "
             "fix shipped in 0.16.6", "https://github.com/advisories/GHSA-jrvg-vw6c-rp59", introduced="0.8.0"),
    # The Inspector has two release lines, each with fixes of its own: 0.x and 1.0 (npm's tag v1-latest), and 2.x.
    Advisory(NPM, "@modelcontextprotocol/inspector", None, "1.0.7", "GHSA-v2gx-m79c-pvxj",
             "the guard of its OAuth requests against internal addresses takes a NAT64 address (64:ff9b::/96) for a "
             "public one, so on a network with NAT64 a malicious MCP server can have the Inspector fetch a cloud's "
             "metadata address; before 1.0.6 such a server can also crash it with an endless event stream "
             "(GHSA-3xgv-mvj6-g78r), and up to 1.0.2 the Inspector can be made to run commands on your machine "
             "(CVE-2025-49596 before 0.14.1, CVE-2025-58444 before 0.16.6, GHSA-4fc4-wcmh-4g86 from 0.13.0 on); "
             "up to 1.0.4 its guard also lets some cloud metadata addresses through (GHSA-fvg8-f358-w2c8), and up to "
             "1.0.3 a server's output schema can stall it (GHSA-2fw8-7jmw-r937); 1.0.7 has the fixes of the 0.x "
             "and 1.0 releases, and of the 2.x releases only 2.17.0 and later have them", _INSPECTOR),
    Advisory(NPM, "@modelcontextprotocol/inspector", None, "2.17.0", "GHSA-v2gx-m79c-pvxj",
             "the guard of its OAuth requests against internal addresses takes a NAT64 address (64:ff9b::/96) for a "
             "public one, so on a network with NAT64 a malicious MCP server can have the Inspector fetch a cloud's "
             "metadata address; before 2.16.0 such a server can also crash it with an endless response or event "
             "stream (GHSA-9w48-x22j-rrm7 up to 2.14.0, GHSA-3xgv-mvj6-g78r from 2.7.0 to 2.15.0), and up to 2.11.0 "
             "(GHSA-q978-78c7-phqw) a remote server can run code on your machine through the address of its OAuth "
             "authorization page, on Windows and WSL; from 2.10.0 to 2.14.0 another program of the machine can take "
             "the bearer tokens of its clients on Windows (GHSA-5572-x678-xmv8), up to 2.14.0 its guard also lets "
             "some cloud metadata addresses through (GHSA-fvg8-f358-w2c8), 2.14.0 has GHSA-pp85-586h-2m95, and up "
             "to 2.13.0 GHSA-h9j8-vj8g-v3gg, GHSA-rwv7-mh2c-ff2p and GHSA-2fw8-7jmw-r937", _INSPECTOR,
             introduced="2.0.0"),
    # The Inspector's server is a package of its own. These advisories are the Inspector repository's own; on
    # 2026-12-04 GHSA-v2gx-m79c-pvxj was not yet in GitHub's reviewed advisory database.
    Advisory(NPM, "@modelcontextprotocol/inspector-server", None, "1.0.7", "GHSA-v2gx-m79c-pvxj",
             "the guard of its OAuth requests against internal addresses takes a NAT64 address (64:ff9b::/96) for a "
             "public one, so on a network with NAT64 a malicious MCP server can have it fetch a cloud's metadata "
             "address; up to 1.0.4 that guard also lets some cloud metadata addresses through (GHSA-fvg8-f358-w2c8)",
             _INSPECTOR),
    # The npm reference servers were numbered by date (2025.1.14 to 2026.8.31) and went back to semantic versions
    # at 1.0.0. The dated releases never got the fixes of 2.4.0 and 2.3.1, so each package has a second entry for them.
    Advisory(NPM, "@modelcontextprotocol/server-filesystem", None, "2.4.0", "GHSA-rq2p-q7c4-6g27",
             "escapes from the allowed folders through a symbolic link swapped in after the path is checked: the "
             "listing tools return names from outside them, and before 2.3.0 files from outside them can be read "
             "(GHSA-p9cv-8g75-4xcg, GHSA-7m4x-rv66-mxhh); versions before 2.0.1 have more, and the 0.x releases "
             "CVE-2025-53109 and CVE-2025-53110 too", _SERVERS),
    Advisory(NPM, "@modelcontextprotocol/server-filesystem", None, "2.4.0", "GHSA-rq2p-q7c4-6g27, GHSA-p9cv-8g75-4xcg",
             "escapes from the allowed folders through a symbolic link swapped in after the path is checked, and "
             "before 2025.7.1 through a path prefix match and plain symbolic links too (CVE-2025-53109, "
             "CVE-2025-53110); the package went back to semantic versions at 1.0.0, so 2.4.0 is the newer release, "
             "though a package manager ranks it lower", _SERVERS,
             introduced="2025.1.14", last_affected="2026.8.31"),
    Advisory(NPM, "@modelcontextprotocol/server-everything", None, "2.3.1", "GHSA-38j4-j742-j7r3",
             "the guard of its gzip tool against private addresses takes a NAT64 address (64:ff9b::/96) for a "
             "public one, and in 1.0.0 and 2.0.0 (GHSA-mvf5-2qqv-rg3c) a web page can read the server's "
             "environment variables when it runs over HTTP, not stdio", _SERVERS),
    Advisory(NPM, "@modelcontextprotocol/server-everything", None, "2.3.1", "GHSA-mvf5-2qqv-rg3c",
             "a web page can read the server's environment variables when it runs over HTTP, not stdio, and from "
             "2026.1.14 on (GHSA-38j4-j742-j7r3) the guard of its gzip tool against private addresses takes a NAT64 "
             "address for a public one; the package went back to semantic versions at 1.0.0, so 2.3.1 is the newer "
             "release, though a package manager ranks it lower", _SERVERS,
             introduced="2025.9.24", last_affected="2026.8.31"),
    # The npm reference server for memory was numbered by date as well. Its advisory counts the releases from 1.0.0
    # to the fix and none of the dated ones, so it has one entry.
    Advisory(NPM, "@modelcontextprotocol/server-memory", None, "2.2.2", "GHSA-48j5-hj63-c82c",
             "another user of the machine who can write to the folder of the memory file can have the server make a "
             "file of yours readable, by a symbolic link put in the place of its temporary file while it saves",
             _SERVERS, introduced="1.0.0"),
    Advisory(PYPI, "mcp-server-git", None, "2026.11.27",
             "GHSA-6663-fm5v-gqm5, GHSA-3whj-m8jj-x97q, GHSA-5pwg-5xfw-x322, GHSA-f33v-89w7-f9vc",
             "where Git LFS is installed, the git configuration of a repository can run a program on your machine "
             "when the read-only git_status tool is used, git_show can return files from outside the repository "
             "that --repository allows, and an error message gives away the server's environment variables; "
             "versions from 2026.11.4 on have GHSA-wvv2-676g-r57j and GHSA-qf89-h82f-h5r5 too, those before "
             "2026.11.18 GHSA-87qg-cmw8-jc5m, GHSA-pm7p-vphh-2cg7, GHSA-8wv7-r664-7594 and GHSA-r2q8-f657-4r56, "
             "those from 2026.11.4 to before 2026.11.18 GHSA-h2g3-rwxm-xfm3 and GHSA-9vjp-x34c-xg6v (git_merge runs "
             "a command the repository's configuration names), those before 2026.11.11 GHSA-6hqx-gqrx-c5r2, and "
             "older ones CVE-2026-134465, CVE-2026-27735, CVE-2025-68143, CVE-2025-68144 and CVE-2025-68145",
             _SERVERS),
    Advisory(PYPI, "mcp-server-fetch", None, "2026.11.27",
             "GHSA-f9hh-cmx9-2f23 before 2026.11.11, GHSA-g7v6-hfx3-8rv6 from 2026.10.10 on",
             "it fetches a page that the site's robots.txt disallows when the address spells the path another way "
             "(//private before 2026.11.11; with a backslash or a path parameter from 2026.10.10 on), and in "
             "2026.10.10 and the versions after it that come before 2026.11.11 (CVE-2026-134492, and "
             "GHSA-v38p-wf49-hx2j up to 2026.10.19) its guard against private addresses can be passed", _SERVERS, introduced="0.6.1"),
    # Four advisories of the package's own repository, which count 0.20.0 to 1.0.1 and 1.1.0 to 1.4.0 between them;
    # GHSA-xfxg-8r4q-wj4v names 1.4.0 both as affected and as patched, so 1.5.0 is the first version none counts.
    # GHSA-8qf9-62x2-82pp is reviewed in GitHub's database; the others were not checked there.
    Advisory(NPM, "chrome-devtools-mcp", None, "1.5.0",
             "CVE-2026-53765 (GHSA-3pvj-jv98-qhjq) up to 1.0.1, GHSA-5hw5-4q87-m6x9 from 1.1.0 to 1.4.0",
             "up to 1.0.1 a path is checked against the allowed roots before its symbolic links are resolved "
             "(CVE-2026-53766, GHSA-8qf9-62x2-82pp, from 0.24.0 on) and its daemon.pid file is written through a "
             "symbolic link in /tmp; from 1.1.0 to 1.4.0 an output path a browser extension rewrites can escape the "
             "roots, and from 1.2.0 on a service worker's fetches pass its allow and block lists of addresses "
             "(GHSA-xfxg-8r4q-wj4v)", "https://github.com/ChromeDevTools/chrome-devtools-mcp/security/advisories",
             introduced="0.20.0"),
    Advisory(NPM, "@playwright/mcp", None, "0.0.40", "CVE-2025-9611, GHSA-6fg3-hvw7-2fwq",
             "it does not check the Origin header of incoming connections, so through DNS rebinding a web page can "
             "reach the server running on your machine and use all its tools",
             "https://github.com/advisories/GHSA-6fg3-hvw7-2fwq"),
    # fastmcp is launched as a program too (fastmcp run). Its 3.x line and its 4.x line each have a fix.
    Advisory(PYPI, "fastmcp", None, "3.4.10", "CVE-2026-32871 (GHSA-vv7q-7jx5-f767) before 3.2.0, "
             "GHSA-7xgj-8392-5q4r from 3.0.0 on",
             "before 3.2.0 its OpenAPI provider lets a path parameter reach other endpoints of the backend with the "
             "provider's credentials (path traversal and SSRF), and from 3.0.0 a caller who knows a tool's name can "
             "call a tool or read a resource that a transform hid, without its authorization check; the 4.x releases "
             "before 4.1.2 have the second flaw too", "https://github.com/advisories/GHSA-7xgj-8392-5q4r"),
    Advisory(PYPI, "fastmcp", None, "4.1.2", "GHSA-7xgj-8392-5q4r from 4.0.0, GHSA-vqqp-x5qm-5qp4",
             "a caller who knows a tool's name can call a tool or read a resource that a transform hid, without its "
             "authorization check, and its OAuth client-credentials providers are not bound to the expected "
             "authorization server, so a malicious MCP server can have the client secret sent to one of its choosing",
             "https://github.com/advisories/GHSA-vqqp-x5qm-5qp4", introduced="4.0.0a1"),
    # Servers with advisories of October and November 2026, read on the advisories' own pages on 2026-12-04, with
    # the newest release read from the registry. Their repositories hold older advisories too, which the summaries
    # do not name one by one; none of them counts a version from `fixed` on as far as the pages read show.
    Advisory(PYPI, "mcp-atlassian", None, "0.24.8", "GHSA-68x4-2r5j-m2jr",
             "its Confluence comment tools store text as raw storage format, which allows stored cross-site scripting "
             "and server-side macro injection; 0.24.7 also has GHSA-rw8f-cvm7-4j63 and 0.24.5 to 0.24.7 "
             "GHSA-v49j-6r3q-mm6w (only with PAC/WPAD proxy support enabled), and the versions before have many "
             "more, several of them in its HTTP mode only",
             "https://github.com/sooperset/mcp-atlassian/security/advisories"),
    Advisory(NPM, "@zereight/mcp-gitlab", None, "3.1.2", "GHSA-3fwh-c74v-78v3",
             "it forwards the Private-Token and JOB-TOKEN headers to the target of a cross-origin redirect, so the "
             "GitLab token can reach another host; before 3.0.0 two tools also skip the project allowlist "
             "(GHSA-m5c2-qwp8-3jwx), and 2.2.5 to 2.3.6 skip it for any API path without a project "
             "(CVE-2026-137187, GHSA-5xhm-p3jx-2fmc)", "https://github.com/zereight/gitlab-mcp/security/advisories"),
    # GHSA-8v48-c263-r637 is unreviewed in GitHub's database, with "Unknown" versions: its title says "before
    # 4.2.0", and release v4.2.0 adds "flag-shaped operand checks in the remaining tools".
    Advisory(NPM, "mcp-server-kubernetes", None, "4.2.0",
             "CVE-2026-134817 (GHSA-8v48-c263-r637), CVE-2026-104776 (GHSA-6963-p4fp-2wxw) up to 4.1.0",
             "in its HTTP mode only (SSE or Streamable HTTP, not stdio): a client can pass kubectl flags such as "
             "--filename as the values of the tools' arguments, and up to 4.1.0 kubectl_patch reads any file of the "
             "server through patchFile", "https://github.com/advisories/GHSA-8v48-c263-r637"),
    Advisory(PYPI, "jupyter-mcp-server", None, "2.1.3",
             "CVE-2026-137189 (GHSA-f8rf-rcrx-h6r9), CVE-2026-77359 and CVE-2026-77318 up to 1.0.2",
             "in its HTTP mode only (streamable-http, not stdio): a request with a forged Host header passes its "
             "check against requests from a browser, and up to 1.0.2 its management routes have neither that "
             "check (GHSA-9x8x-crjq-g64h) nor the token (GHSA-24pw-rf5p-mgp7)",
             "https://github.com/advisories/GHSA-f8rf-rcrx-h6r9"),
    # The same advisories count the npm and the PyPI package, with the same fix, but for GHSA-r2qv-x3rg-p49m.
    Advisory(NPM, "codebase-memory-mcp", None, "0.10.0",
             "CVE-2026-114499 (GHSA-cjhf-76h2-4hwg), and before 0.9.0 GHSA-2vj2-hwgx-6f23, GHSA-8xwq-xv2x-853r and "
             "GHSA-vpgh-g3jg-ggx9",
             "a repository's .gitignore can stall its indexer; before 0.9.0 a tool argument can inject a git option "
             "that writes a file outside the project, and an imported artifact or a query can corrupt its memory; "
             "before 0.9.1-rc.1, on Windows with its optional UI, any process can be ended (GHSA-r2qv-x3rg-p49m)",
             "https://github.com/DeusData/codebase-memory-mcp/security/advisories"),
    Advisory(PYPI, "codebase-memory-mcp", None, "0.10.0",
             "CVE-2026-114499 (GHSA-cjhf-76h2-4hwg), CVE-2026-114497 (GHSA-r2qv-x3rg-p49m), and before 0.9.0 "
             "GHSA-2vj2-hwgx-6f23, GHSA-8xwq-xv2x-853r and GHSA-vpgh-g3jg-ggx9",
             "a repository's .gitignore can stall its indexer, and on Windows with its optional UI any process can "
             "be ended; before 0.9.0 a tool argument can inject a git option that writes a file outside the "
             "project, and an imported artifact or a query can corrupt its memory",
             "https://github.com/DeusData/codebase-memory-mcp/security/advisories"),
    # GHSA-qwwm-vrm9-4mw8 gives "< 3.8.5" as its affected versions and "<= 3.8.0" in its text: the field is kept.
    Advisory(NPM, "mcp-ssh-manager", None, "3.8.5",
             "CVE-2026-129995 (GHSA-qwwm-vrm9-4mw8), CVE-2026-77383 (GHSA-4jx9-2fwj-pg4j) up to 3.6.6",
             "its ssh_backup tools build shell commands from the tools' arguments, so a caller can run commands on "
             "the server's machine (the advisory's text names versions up to 3.8.0, its affected versions those "
             "before 3.8.5), and up to 3.6.6 so can its database tools",
             "https://github.com/advisories/GHSA-qwwm-vrm9-4mw8"),
    Advisory(NPM, "@doist/todoist-mcp", None, "10.3.3", "CVE-2026-76807 (GHSA-833v-v58w-294h)",
             "in its HTTP mode only (the optional Streamable HTTP server, not stdio): it accepts requests with a "
             "Host and Origin a web page chooses, so through DNS rebinding a web page can use its tools; the "
             "package has since moved to @todoist/mcp",
             "https://github.com/advisories/GHSA-833v-v58w-294h"),
)

# Well-known MCP server packages (and the tools people run beside them), by registry.
POPULAR: dict[str, tuple[str, ...]] = {
    NPM: (
        "@modelcontextprotocol/server-filesystem",
        "@modelcontextprotocol/server-memory",
        "@modelcontextprotocol/server-everything",
        "@modelcontextprotocol/server-sequential-thinking",
        "@modelcontextprotocol/server-github",
        "@modelcontextprotocol/server-puppeteer",
        "@modelcontextprotocol/server-brave-search",
        "@modelcontextprotocol/server-slack",
        "@modelcontextprotocol/server-postgres",
        "@modelcontextprotocol/inspector",
        "@modelcontextprotocol/inspector-server",
        "mcp-remote",
        "@playwright/mcp",
        "@upstash/context7-mcp",
        "@notionhq/notion-mcp-server",
        "firecrawl-mcp",
        "@supabase/mcp-server-supabase",
        "chrome-devtools-mcp",
        "@browsermcp/mcp",
        "@stripe/mcp",
    ),
    PYPI: (
        "mcp-server-git",
        "mcp-server-fetch",
        "mcp-server-time",
        "mcp-server-sqlite",
        "fastmcp",
    ),
}

# Legitimate packages that happen to be one edit from a POPULAR name: never reported as typosquats.
LOOKALIKES_OK: dict[str, frozenset[str]] = {
    NPM: frozenset(),
    PYPI: frozenset(),
}

# Names shorter than this are not compared: too many real packages are one edit apart.
MIN_TYPOSQUAT_CHARS = 6
