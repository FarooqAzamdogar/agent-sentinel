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
                 too. An exact match never warns, nor does a name in LOOKALIKES_OK.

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
             "1.0.7 has the fixes of the 0.x and 1.0 releases, and of the 2.x releases only 2.17.0 and later have "
             "them", _INSPECTOR),
    Advisory(NPM, "@modelcontextprotocol/inspector", None, "2.17.0", "GHSA-v2gx-m79c-pvxj",
             "the guard of its OAuth requests against internal addresses takes a NAT64 address (64:ff9b::/96) for a "
             "public one, so on a network with NAT64 a malicious MCP server can have the Inspector fetch a cloud's "
             "metadata address; before 2.16.0 such a server can also crash it with an endless response or event "
             "stream (GHSA-9w48-x22j-rrm7 up to 2.14.0, GHSA-3xgv-mvj6-g78r from 2.7.0 to 2.15.0), and up to 2.11.0 "
             "(GHSA-q978-78c7-phqw) a remote server can run code on your machine through the address of its OAuth "
             "authorization page, on Windows and WSL", _INSPECTOR, introduced="2.0.0"),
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
             "those before 2026.11.11 GHSA-6hqx-gqrx-c5r2, and older ones CVE-2026-134465, CVE-2026-27735, "
             "CVE-2025-68143, CVE-2025-68144 and CVE-2025-68145", _SERVERS),
    Advisory(PYPI, "mcp-server-fetch", None, "2026.11.27",
             "GHSA-f9hh-cmx9-2f23 before 2026.11.11, GHSA-g7v6-hfx3-8rv6 from 2026.10.10 on",
             "it fetches a page that the site's robots.txt disallows when the address spells the path another way "
             "(//private before 2026.11.11; with a backslash or a path parameter from 2026.10.10 on), and in "
             "2026.10.10 and the versions after it that come before 2026.11.11 (CVE-2026-134492, and "
             "GHSA-v38p-wf49-hx2j up to 2026.10.19) its guard against private addresses can be passed", _SERVERS, introduced="0.6.1"),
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
