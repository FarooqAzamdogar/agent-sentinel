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
                 so it fails too. An entry counts every version from `first_bad`
                 on, unless it gives `only`: the versions of a package that was
                 taken over for a time and has had clean releases since. Then
                 exactly those versions fail, a run that pins another one is
                 not reported, and a run without a pinned version gets a warning
                 that names them.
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
(The bridge's pin, bridge.py, is above that range.) Nor is GHSA-rvjm-7hvp-f868,
of 2026-11-17, about jupyter-mcp-server: its management routes can be passed
through its connect_to_jupyter tool, and its /mcp route answers any web page;
it counts the versions "<= commit fe0a1d4f0592" and gives no patched version,
so no released version can be named as the fix.

Nor, from the advisories of 2026-12-09: CVE-2026-147531, about the
electron-mcp-server of github.com/amafjarkasi, whose name on npm belongs to
another project (github.com/halilural/electron-mcp-server): an entry would warn
the users of an unrelated package. Nor typesense-mcp-server, ast-mcp-server,
Pixelorama-MCP and web3-research-mcp, released continuously: their advisories
count versions "up to" a commit and name no released version as the fix.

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

LAST_UPDATED = "2026-12-24"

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
    # MALICIOUS: the versions that are malware, and no others, of a package that has had clean releases since
    # it was taken over. Left empty, every version from `first_bad` on counts.
    only: tuple[str, ...] = ()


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
    # Two advisories of GitHub's database (2026-07-27 for 0.0.1 and 0.0.2, 2026-08-20 for ">= 0"), read
    # 2026-12-11. The real fetch server is mcp-server-fetch on PyPI (VULNERABLE below); this is the npm name.
    Advisory(NPM, "mcp-server-fetch", "0.0.0", None, "GHSA-rh9p-4pg3-8628, GHSA-88f3-qjxp-rpp3",
             "a package that is malware, published on npm under the name of the reference fetch server, which "
             "lives on PyPI: every version counts, and a computer that installed or ran it should be considered "
             "fully compromised", "https://github.com/advisories/GHSA-rh9p-4pg3-8628"),
    # GitHub's advisory (malware, published 2026-12-11, read 2026-12-23) counts exactly one release, the one
    # named below, and no patched version; OSV's MAL-2026-21771 lists the same one and says 0.18.0 is the last
    # clean release. The dropper is in the server's own start (zotero_mcp/cli.py, called at the start of
    # main()), so running the package to ask its version runs it. An entry counts every version from
    # `first_bad` on: a clean release after it would be counted until this list is updated, which is the safer
    # mistake of the two. (The number is also the one bridge.py pins mcp-remote to, by chance: tests/test_bridge.py
    # knows this entry.)
    Advisory(PYPI, "zotero-mcp-server", "0.18.1", None, "GHSA-997x-r2vh-w8r5, MAL-2026-21771",
             "a release of the Zotero server that was hijacked: its code fetches and runs a remote payload as "
             "the server starts. 0.18.0 is the last release the advisories call clean",
             "https://github.com/advisories/GHSA-997x-r2vh-w8r5"),
    # Nine packages a research pass of 2026-12-23 named from news reports. GitHub's database showed no malware
    # advisory for them that day; OSV's does (the OpenSSF malicious-packages records, read through api.osv.dev
    # on 2026-12-24), each with the versions written here and no range. The first three are AntV's chart
    # servers, real packages: OSV's record says they were among "631 malicious versions across 314 npm
    # packages" published "in an automated 22-minute burst" from a taken-over npm account on 2026-05-19, each
    # with a `preinstall` step that runs an obfuscated program. Only those versions count (`only`): the
    # packages have gone on since. The other six are packages that are malware themselves by their records
    # (five pass for a well-known library by its name, its author and its README), so every version from the
    # lowest one listed counts, as for the entries above.
    Advisory(NPM, "@antv/mcp-server-antv", "0.2.8", None, "MAL-2026-4068",
             "two releases published from a taken-over npm account on 2026-05-19: installing one runs an "
             "obfuscated program in a preinstall step", "https://osv.dev/vulnerability/MAL-2026-4068",
             only=("0.2.8", "0.3.8")),
    Advisory(NPM, "mcp-echarts", "0.8.1", None, "MAL-2026-4146",
             "two releases published from a taken-over npm account on 2026-05-19: installing one runs an "
             "obfuscated program in a preinstall step", "https://osv.dev/vulnerability/MAL-2026-4146",
             only=("0.8.1", "0.9.1")),
    Advisory(NPM, "mcp-mermaid", "0.5.1", None, "MAL-2026-4147",
             "two releases published from a taken-over npm account on 2026-05-19: installing one runs an "
             "obfuscated program in a preinstall step", "https://osv.dev/vulnerability/MAL-2026-4147",
             only=("0.5.1", "0.6.1")),
    Advisory(NPM, "@iflow-mcp/watercrawl-watercrawl-mcp", "1.3.0", None, "MAL-2026-1930, GHSA-rg84-r52h-2rgw",
             "a package found to contain malicious code (the records list 1.3.0 to 1.3.4)",
             "https://osv.dev/vulnerability/MAL-2026-1930"),
    Advisory(PYPI, "openai-mcp", "2.41.1", None, "MAL-2026-5320, PYSEC-2026-1072",
             "a package that is malware and passes for OpenAI's Python library by its name and its modules",
             "https://osv.dev/vulnerability/MAL-2026-5320"),
    Advisory(PYPI, "tiktoken-mcp", "0.13.1", None, "MAL-2026-5326, PYSEC-2026-1075",
             "a package that is malware and passes for OpenAI's tiktoken by its name, summary and author",
             "https://osv.dev/vulnerability/MAL-2026-5326"),
    Advisory(PYPI, "instructor-mcp", "1.15.2", None, "MAL-2026-5317, PYSEC-2026-1069",
             "a package that is malware and passes for the instructor library by its authors, README and "
             "repository address", "https://osv.dev/vulnerability/MAL-2026-5317"),
    Advisory(PYPI, "ray-mcp-server", "0.2.1", None, "MAL-2026-5325, PYSEC-2026-1074",
             "a package found to contain malicious code", "https://osv.dev/vulnerability/MAL-2026-5325"),
    Advisory(PYPI, "langchain-core-mcp", "1.4.2", None, "MAL-2026-5318, PYSEC-2026-1070",
             "a package that is malware and passes for langchain-core by the publisher its metadata names",
             "https://osv.dev/vulnerability/MAL-2026-5318"),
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
    Advisory(NPM, "@modelcontextprotocol/inspector", None, "1.0.8",
             "GHSA-v2gx-m79c-pvxj up to 1.0.6, GHSA-2mr9-588x-f57x from 0.10.2",
             "up to 1.0.7 its command line and terminal interface print the control characters a server sends to "
             "your terminal (GHSA-2mr9-588x-f57x, from 0.10.2), and from 0.20.0 a server's MCP App can take its "
             "frame to a site of its choosing while the proxy keeps relaying tool output to it "
             "(GHSA-v2hc-926m-x3hr); up to 1.0.6 the guard of its OAuth requests against internal addresses takes a "
             "NAT64 address (64:ff9b::/96) for a public one, so on a network with NAT64 a malicious MCP server can "
             "have the Inspector fetch a cloud's metadata address; before 1.0.6 such a server can also crash it "
             "with an endless event stream "
             "(GHSA-3xgv-mvj6-g78r), and up to 1.0.2 the Inspector can be made to run commands on your machine "
             "(CVE-2025-49596 before 0.14.1, CVE-2025-58444 before 0.16.6, GHSA-4fc4-wcmh-4g86 from 0.13.0 on); "
             "up to 1.0.4 its guard also lets some cloud metadata addresses through (GHSA-fvg8-f358-w2c8), and up to "
             "1.0.3 a server's output schema can stall it (GHSA-2fw8-7jmw-r937); 1.0.8 has the fixes of the 0.x "
             "and 1.0 releases, and of the 2.x releases only 2.18.0 and later have them", _INSPECTOR),
    Advisory(NPM, "@modelcontextprotocol/inspector", None, "2.18.0", "GHSA-2mr9-588x-f57x",
             "its command line and terminal interface print the control characters a server sends to your "
             "terminal; before 2.17.0 (GHSA-v2gx-m79c-pvxj) the guard of its OAuth requests against internal "
             "addresses takes a NAT64 address (64:ff9b::/96) for a public one, so on a network with NAT64 a "
             "malicious MCP server can have the Inspector fetch a cloud's metadata address; before 2.16.0 such a "
             "server can also crash it with an endless response or event "
             "stream (GHSA-9w48-x22j-rrm7 up to 2.14.0, GHSA-3xgv-mvj6-g78r from 2.7.0 to 2.15.0), and up to 2.11.0 "
             "(GHSA-q978-78c7-phqw) a remote server can run code on your machine through the address of its OAuth "
             "authorization page, on Windows and WSL; from 2.10.0 to 2.14.0 another program of the machine can take "
             "the bearer tokens of its clients on Windows (GHSA-5572-x678-xmv8), up to 2.14.0 its guard also lets "
             "some cloud metadata addresses through (GHSA-fvg8-f358-w2c8), 2.14.0 has GHSA-pp85-586h-2m95, and up "
             "to 2.13.0 GHSA-h9j8-vj8g-v3gg, GHSA-rwv7-mh2c-ff2p and GHSA-2fw8-7jmw-r937", _INSPECTOR,
             introduced="2.0.0-rc.1"),
    # The Inspector's server and its command line are packages of their own. These advisories are the Inspector
    # repository's own; on 2026-12-04 GHSA-v2gx-m79c-pvxj was not yet in GitHub's reviewed advisory database.
    Advisory(NPM, "@modelcontextprotocol/inspector-server", None, "1.0.8",
             "GHSA-v2gx-m79c-pvxj up to 1.0.6, GHSA-v2hc-926m-x3hr from 0.20.0",
             "from 0.20.0 a server's MCP App can take its frame to a site of its choosing while the proxy keeps "
             "relaying tool output to it; up to 1.0.6 the guard of its OAuth requests against internal addresses "
             "takes a NAT64 address (64:ff9b::/96) for a public one, so on a network with NAT64 a malicious MCP "
             "server can have it fetch a cloud's metadata address, and up to 1.0.4 that guard also lets some cloud "
             "metadata addresses through (GHSA-fvg8-f358-w2c8)", _INSPECTOR),
    Advisory(NPM, "@modelcontextprotocol/inspector-cli", None, "1.0.8", "GHSA-2mr9-588x-f57x",
             "it prints the control characters a server sends to your terminal", _INSPECTOR, introduced="0.10.2"),
    # The npm reference servers were numbered by date (2025.1.14 to 2026.8.31) and went back to semantic versions
    # at 1.0.0. The dated releases never got the fixes of 2.4.2 and 2.4.1, so each package has a second entry for them.
    # The advisories of 2026-12-05 count every version below the fix ("< 2.4.2", "< 2.4.1") and name no dated one.
    Advisory(NPM, "@modelcontextprotocol/server-filesystem", None, "2.4.2", "GHSA-74fx-4rhc-wgcp, GHSA-6ffx-f875-85xq",
             "its --read-only-dir folders can be written on a case-insensitive Linux mount, and the errors about "
             "symbolic links tell whether a file outside the allowed folders exists and where; before 2.4.0 "
             "(GHSA-rq2p-q7c4-6g27) a symbolic link swapped in after the path is checked lets the listing tools "
             "return names from outside them, and before 2.3.0 files from outside them can be read "
             "(GHSA-p9cv-8g75-4xcg, GHSA-7m4x-rv66-mxhh); versions before 2.0.1 have more, and the 0.x releases "
             "CVE-2025-53109 and CVE-2025-53110 too", _SERVERS),
    Advisory(NPM, "@modelcontextprotocol/server-filesystem", None, "2.4.2", "GHSA-rq2p-q7c4-6g27, GHSA-p9cv-8g75-4xcg",
             "escapes from the allowed folders through a symbolic link swapped in after the path is checked, and "
             "before 2025.7.1 through a path prefix match and plain symbolic links too (CVE-2025-53109, "
             "CVE-2025-53110); the package went back to semantic versions at 1.0.0, so 2.4.2 is the newer release, "
             "though a package manager ranks it lower", _SERVERS,
             introduced="2025.1.14", last_affected="2026.8.31"),
    Advisory(NPM, "@modelcontextprotocol/server-everything", None, "2.4.1", "GHSA-669j-gr7x-36h5",
             "a resource made from a gzip file can exhaust its memory when the file comes in one-byte HTTP chunks; "
             "before 2.3.1 (GHSA-38j4-j742-j7r3) the guard of its gzip tool against private addresses takes a NAT64 "
             "address (64:ff9b::/96) for a public one, and in 1.0.0 and 2.0.0 (GHSA-mvf5-2qqv-rg3c) a web page can "
             "read the server's environment variables when it runs over HTTP, not stdio", _SERVERS),
    Advisory(NPM, "@modelcontextprotocol/server-everything", None, "2.4.1", "GHSA-mvf5-2qqv-rg3c",
             "a web page can read the server's environment variables when it runs over HTTP, not stdio, and from "
             "2026.1.14 on (GHSA-38j4-j742-j7r3) the guard of its gzip tool against private addresses takes a NAT64 "
             "address for a public one; the package went back to semantic versions at 1.0.0, so 2.4.1 is the newer "
             "release, though a package manager ranks it lower", _SERVERS,
             introduced="2025.9.24", last_affected="2026.8.31"),
    # The npm reference server for memory was numbered by date as well. Its advisories count every version below the
    # fix ("< 2.2.3"), so the 0.x releases too, and none of the dated ones: it has one entry.
    Advisory(NPM, "@modelcontextprotocol/server-memory", None, "2.2.3", "GHSA-8qfg-5898-h84g, GHSA-72p8-6x4x-6673",
             "a symbolic link put in the place of the memory file makes the server give away where it points when it "
             "saves, and one raced in the place of its lock file lets it touch any file of the user it runs as; "
             "from 1.0.0 up to 2.2.1 (GHSA-48j5-hj63-c82c) another user of the machine who can write to the folder "
             "of the memory file can have the server make a file of yours readable, by a symbolic link put in the "
             "place of its temporary file while it saves", _SERVERS),
    Advisory(PYPI, "mcp-server-git", None, "2026.12.5",
             "GHSA-3r4g-w7c3-fqrx, GHSA-crwj-9h86-9238, GHSA-jc92-w368-24f3",
             "a repository can run a program on your machine through several of its tools: its gpg.program through "
             "git_merge and git_branch, and the filter drivers of its submodules and of a hidden .git (five of the "
             "advisories of 2026-12-05 are critical); up to 2026.11.27 (GHSA-j4hr-p3xr-v32q) the hooks its "
             ".git/config defines run on git_status with Git 2.54 or later, and 2026.11.27 (GHSA-33p6-82cm-6c2c) "
             "runs the ssh helper of a nested submodule's configuration on git_add; before 2026.11.27, where Git LFS "
             "is installed, the git configuration of a repository can run a program on your machine when the "
             "read-only git_status tool is used (GHSA-6663-fm5v-gqm5), git_show can return files from outside the "
             "repository that --repository allows (GHSA-3whj-m8jj-x97q, GHSA-5pwg-5xfw-x322), and an error message "
             "gives away the server's environment variables (GHSA-f33v-89w7-f9vc); of those versions, the ones from "
             "2026.11.4 on have GHSA-wvv2-676g-r57j and GHSA-qf89-h82f-h5r5 too, those before "
             "2026.11.18 GHSA-87qg-cmw8-jc5m, GHSA-pm7p-vphh-2cg7, GHSA-8wv7-r664-7594 and GHSA-r2q8-f657-4r56, "
             "those from 2026.11.4 to before 2026.11.18 GHSA-h2g3-rwxm-xfm3 and GHSA-9vjp-x34c-xg6v (git_merge runs "
             "a command the repository's configuration names), those before 2026.11.11 GHSA-6hqx-gqrx-c5r2, and "
             "older ones CVE-2026-134465, CVE-2026-27735, CVE-2025-68143, CVE-2025-68144 and CVE-2025-68145",
             _SERVERS),
    # GHSA-hv7x-73r7-c6pf (published 2026-12-11, "<= 2026.12.5", patched 2026.12.11) is in the list of the
    # repository's own advisories (api.github.com/repos/modelcontextprotocol/servers/security-advisories, read
    # 2026-12-15), not yet in GitHub's database.
    Advisory(PYPI, "mcp-server-fetch", None, "2026.12.11",
             "GHSA-hv7x-73r7-c6pf, GHSA-ggc4-rvqq-2xjh, GHSA-m4f6-xq5r-g74q",
             "up to 2026.12.5 its 5 MiB limit on a reply counts only the bytes that come out of decompression, so "
             "a compressed reply that expands to nothing is read without end; before 2026.12.5 "
             "it ignores a robots.txt that starts with a UTF-8 BOM, a punycode charset in a reply's Content-Type "
             "hangs it for 16 minutes, and a small page can exhaust its memory; before 2026.11.27 "
             "(GHSA-f9hh-cmx9-2f23 before 2026.11.11, GHSA-g7v6-hfx3-8rv6 from 2026.10.10 on) it fetches a page that "
             "the site's robots.txt disallows when the address spells the path another way "
             "(//private before 2026.11.11; with a backslash or a path parameter from 2026.10.10 on), and in "
             "2026.10.10 and the versions after it that come before 2026.11.11 (CVE-2026-134492, and "
             "GHSA-v38p-wf49-hx2j up to 2026.10.19) its guard against private addresses can be passed", _SERVERS),
    # Five advisories of the package's own repository, which count 0.20.0 to 1.0.1 and 0.24.0 to 1.6.0 between them;
    # GHSA-f843-mx7w-9v6r (2026-12-07) counts ">=0.24.0, <= 1.6.0", so 1.7.0 is the first version none counts.
    # GHSA-8qf9-62x2-82pp is reviewed in GitHub's database; the others were not checked there.
    Advisory(NPM, "chrome-devtools-mcp", None, "1.7.0",
             "CVE-2026-53765 (GHSA-3pvj-jv98-qhjq) up to 1.0.1, GHSA-f843-mx7w-9v6r from 0.24.0 to 1.6.0",
             "from 0.24.0 to 1.6.0 a file it saves follows a symbolic link swapped in after its path is checked, so "
             "it can be written outside the allowed roots; up to 1.0.1 a path is checked against the allowed roots "
             "before its symbolic links are resolved "
             "(CVE-2026-53766, GHSA-8qf9-62x2-82pp, from 0.24.0 on) and its daemon.pid file is written through a "
             "symbolic link in /tmp; from 1.1.0 to 1.4.0 an output path a browser extension rewrites can escape the "
             "roots, and from 1.2.0 to 1.4.0 a service worker's fetches pass its allow and block lists of addresses "
             "(GHSA-xfxg-8r4q-wj4v)", "https://github.com/ChromeDevTools/chrome-devtools-mcp/security/advisories",
             introduced="0.20.0"),
    Advisory(NPM, "@playwright/mcp", None, "0.0.40", "CVE-2025-9611, GHSA-6fg3-hvw7-2fwq",
             "it does not check the Origin header of incoming connections, so through DNS rebinding a web page can "
             "reach the server running on your machine and use all its tools",
             "https://github.com/advisories/GHSA-6fg3-hvw7-2fwq"),
    # fastmcp is launched as a program too (fastmcp run). GHSA-78c8-3jhx-5mg7 counts ">= 2.13.0, <= 4.2.3" and was
    # fixed in 4.2.4 only, so the 3.x line, whose other advisories have fixes of its own (3.4.13 the newest), has no
    # version that none of them counts: one entry counts every version below the 4.x fix.
    Advisory(PYPI, "fastmcp", None, "4.2.7", "CVE-2026-32871 (GHSA-vv7q-7jx5-f767) before 3.2.0, "
             "GHSA-78c8-3jhx-5mg7 from 2.13.0 to 4.2.3, GHSA-53cj-f5h2-r9x2 from 4.0.0",
             "its OAuthProxy can redeem one authorization code more than once (GHSA-78c8-3jhx-5mg7, from 2.13.0 to "
             "4.2.3; no 3.x release has the fix), a URI spelt another way reads a resource its gateway denies "
             "(GHSA-53cj-f5h2-r9x2, from 3.0.0 to before 3.4.13 and from 4.0.0 to before 4.2.7), and before 3.4.12 "
             "and 4.2.1 its interactive OAuth client can send its client secret to an authorization server the MCP "
             "server chooses (GHSA-cj55-7cfm-qvf5); before 4.1.2 a caller who knows a tool's name can call a tool a "
             "transform hid, without its authorization check (GHSA-7xgj-8392-5q4r from 3.0.0, fixed in 3.4.10 for "
             "3.x), and before 3.2.0 its OpenAPI provider lets a path parameter reach other endpoints of the backend "
             "with the provider's credentials; before 4.2.1 its OAuthProxy's remembered consent also ignores a change "
             "of the scopes asked for (GHSA-39hv-x76v-j25m, from 2.13.0) and its JWTVerifier accepts a token before "
             "its nbf time (GHSA-p3jh-m45x-q6fj, from 2.6.0), both of low severity",
             "https://github.com/PrefectHQ/fastmcp/security/advisories"),
    # Servers with advisories of October and November 2026, read on the advisories' own pages on 2026-12-04, with
    # the newest release read from the registry. Their repositories hold older advisories too, which the summaries
    # do not name one by one; none of them counts a version from `fixed` on as far as the pages read show.
    # Its repository's three advisories of 2026-12-09 count "<= 0.24.8" (read 2026-12-10); GitHub's database holds
    # the first as the unreviewed GHSA-m2p2-rqh6-2xpx (CVE-2026-149066, "before 0.24.9").
    Advisory(PYPI, "mcp-atlassian", None, "0.24.9",
             "GHSA-v86x-v63q-987r (CVE-2026-149066, GHSA-m2p2-rqh6-2xpx), GHSA-7cp7-gqfv-hg7x, GHSA-pxv4-r367-pv88",
             "a path injection lets a caller reach other authenticated REST endpoints of Confluence, POST requests "
             "included, also with READ_ONLY_MODE=true, a nested fields key moves a Jira issue out of "
             "JIRA_PROJECTS_FILTER, and two Markdown conversions still take quadratic time; before 0.24.8 "
             "(GHSA-68x4-2r5j-m2jr) its Confluence comment tools store text as raw storage format, which allows "
             "stored cross-site scripting and server-side macro injection, 0.24.7 also has GHSA-rw8f-cvm7-4j63 and "
             "0.24.5 to 0.24.7 GHSA-v49j-6r3q-mm6w (only with PAC/WPAD proxy support enabled), and the versions "
             "before have many more, several of them in its HTTP mode only",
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
    # The repository's own advisories of 2026-11-28 to 2026-12-03 count 3.0.0 to 4.4.6 between them (4.4.7 the fix).
    Advisory(NPM, "mcp-ssh-manager", None, "4.4.7",
             "CVE-2026-129995 (GHSA-qwwm-vrm9-4mw8) before 3.8.5, GHSA-m727-8qhq-9f7f from 3.0.0 to 4.4.3, "
             "GHSA-c577-5jq9-pqq3 from 3.5.0 to 4.4.4, GHSA-w6p4-h278-pj6q from 4.3.4 to 4.4.6",
             "a caller can make it run commands on the server's machine: up to 4.4.3 through a path starting with "
             "\"-\" given to ssh_sync (GHSA-m727-8qhq-9f7f), and before 3.8.5 through its ssh_backup tools (up to "
             "3.6.6 its database tools too, CVE-2026-77383); from 4.3.4 to 4.4.6 ssh_deploy can send any file the "
             "server's user can read to a remote server, and from 3.5.0 to 4.4.4 commands in subshells or brace "
             "groups pass its readonly mode", "https://github.com/bvisible/mcp-ssh-manager/security/advisories"),
    Advisory(NPM, "@doist/todoist-mcp", None, "10.3.3", "CVE-2026-76807 (GHSA-833v-v58w-294h)",
             "in its HTTP mode only (the optional Streamable HTTP server, not stdio): it accepts requests with a "
             "Host and Origin a web page chooses, so through DNS rebinding a web page can use its tools; the "
             "package has since moved to @todoist/mcp",
             "https://github.com/advisories/GHSA-833v-v58w-294h"),
    # Servers with advisories of November and December 2026, read on the advisories' own pages on 2026-12-07.
    Advisory(NPM, "mcp-fetch-server", None, "1.2.0",
             "GHSA-fpff-ph4c-32c8 up to 1.1.2, GHSA-rmj9-628v-jcc7 and GHSA-rq4f-4qjc-8cww from 1.1.0",
             "its guard against private addresses can be passed by DNS rebinding, redirects and a proxy the caller "
             "picks, and from 1.1.0 by IPv4-mapped IPv6 addresses; from 1.1.0, where yt-dlp is installed, its "
             "YouTube transcript tool also lets the caller pass options to yt-dlp",
             "https://github.com/zcaceres/fetch-mcp/security/advisories"),
    Advisory(PYPI, "mcp-proxy", None, "0.13.3",
             "GHSA-8grc-q47q-7v3r, GHSA-4h57-262x-9x24 and GHSA-qqp2-rvfh-xvxg from 0.10.0",
             "in its HTTP server mode it does not check the Host and Origin of requests, so a web page can use the "
             "stdio server it exposes (its stdio-to-remote client mode is not affected by that one); from 0.10.0 "
             "its client paths also write credentials to its diagnostic logs and follow redirects to another "
             "origin with your custom credential headers",
             "https://github.com/sparfenyuk/mcp-proxy/security/advisories",
             introduced="0.3.0"),
    Advisory(NPM, "n8n-mcp", None, "2.101.1", "GHSA-gwj8-fp64-q94q, GHSA-68rj-xv59-f2ch",
             "its first check of the addresses it fetches accepts other spellings of private, loopback and cloud "
             "metadata IPv4 addresses (its later checks still refuse them), and its anonymous telemetry can keep "
             "parts of some API keys; older versions have many more advisories, several of them in its HTTP mode "
             "only", "https://github.com/czlonkowski/n8n-mcp/security/advisories"),
    # GHSA-vwq6-4j3w-7rgx (2026-12-02, unreviewed, no package named) is the database's copy of the same CVE.
    Advisory(PYPI, "awslabs.aws-healthomics-mcp-server", None, "0.1.10",
             "CVE-2026-142134 (GHSA-4h8f-6284-fpxp, GHSA-vwq6-4j3w-7rgx)",
             "a crafted workflow bundle can run code as the user who runs the server, with that user's files and AWS "
             "credentials; setting PYTHONSAFEPATH=1 in the server's environment (Python 3.11 or later) is the "
             "advisory's workaround", "https://github.com/awslabs/mcp/security/advisories/GHSA-4h8f-6284-fpxp",
             introduced="0.0.9"),
    # The CVE record (published 2026-11-10, read 2026-12-11) counts 0.2.13 up to 1.5.1.
    Advisory(PYPI, "awslabs.aws-api-mcp-server", None, "1.5.1", "CVE-2026-125271 (GHSA-4wq9-grf3-qg2p)",
             "its security policy compares operation names it normalised wrongly, so a call to an operation whose "
             "name holds consecutive capital letters can pass a policy that denies it or asks first",
             "https://github.com/awslabs/mcp/security/advisories/GHSA-4wq9-grf3-qg2p", introduced="0.2.13"),
    # The CVE record (published 2026-12-08, read 2026-12-11) counts every version below 3.0.3; the npm package's
    # repository is the advisory's.
    Advisory(NPM, "auth-fetch-mcp", None, "3.0.3", "CVE-2026-77625 (GHSA-8252-gw22-5q42)",
             "its guard against private addresses checks only the first address, and auth_fetch and download_media "
             "follow a redirect to any address, so a page can send it to a service on the local network",
             "https://github.com/ymw0407/auth-fetch-mcp/security/advisories/GHSA-8252-gw22-5q42"),
    # Read on the advisory's own page on 2026-12-09 (in GitHub's database since 2026-12-08).
    Advisory(NPM, "@mobilenext/mobile-mcp", None, "0.0.51", "CVE-2026-108391 (GHSA-7fcv-4hr6-54fw)",
             "in its SSE mode only (started with --port; the default stdio transport is not affected): it listens "
             "on every network interface with no authentication, so any machine on the same network can call "
             "every tool, on the phones and emulators attached", "https://github.com/advisories/GHSA-7fcv-4hr6-54fw"),
    # Read on the advisories' own pages on 2026-12-10. The first three are in GitHub's database (reviewed, 2026-12-09);
    # GHSA-4pxc-9x5p-39fc and GHSA-xv5j-cwgj-22r4 are the repository's own advisories, which the database did not
    # hold on 2026-12-10 (its pages for them answered 404). Between them the five count every version up to 0.19.1.
    # The fix of 0.16.1 changes the HTTP mode only ("stdio is unchanged"), so the summary does not call stdio safe.
    Advisory(NPM, "@circleci/mcp-server-circleci", None, "0.19.2",
             "CVE-2026-95856 (GHSA-m9x7-h9px-p447) before 0.16.1, CVE-2026-95855 (GHSA-jwj7-74jh-p5c4) before "
             "0.17.0, CVE-2026-95854 (GHSA-8xjg-jpfh-5257) before 0.18.0, CVE-2026-95857 (GHSA-4pxc-9x5p-39fc) "
             "before 0.19.1, CVE-2026-95858 (GHSA-xv5j-cwgj-22r4) from 0.16.1 to 0.19.1",
             "before 0.19.1 the outputDir of two of its tools lets a caller create folders and write files anywhere "
             "the server's user can, under stdio too; its remote HTTP mode answered without authentication in its "
             "shared-token mode and to DNS rebinding (to 0.19.1 by a Host: localhost with no Origin, listening on "
             "0.0.0.0 by default); before 0.16.1 run_evaluation_tests puts a file name into the shell commands of "
             "the pipeline it generates, and the fix of 0.16.1 covers the HTTP mode only, so under stdio, later "
             "versions too, whoever steers the agent can still reach that; before 0.18.0 three tools that start "
             "pipelines were not marked destructive. The package is deprecated: CircleCI points to its hosted MCP "
             "server or the CircleCI CLI MCP",
             "https://github.com/CircleCI-Public/mcp-server-circleci/security/advisories"),
    # The advisories are unreviewed in GitHub's database (2026-12-09, and 2026-12-15 for the two published on
    # 2026-12-10), name no package and give "Unknown" versions; their text says "before 2.0.0" and they name the
    # v2.0.0 release of github.com/mksglu/context-mode, the repository of the npm package of that name (its
    # newest release 2.2.11 on 2026-12-10).
    Advisory(NPM, "context-mode", None, "2.0.0",
             "CVE-2026-147799 (GHSA-pwgv-w335-7m86), CVE-2026-147795 (GHSA-h64w-fwc4-h8x6), "
             "CVE-2026-147796 (GHSA-jr4q-h3cm-2mm5), CVE-2026-147800 (GHSA-jch3-mpjv-c276)",
             "its ctx_execute tool skips the deny rules of the project's .claude/settings.json and "
             "settings.local.json when CLAUDE_PROJECT_DIR is unset (under another host, or run directly), so "
             "commands those rules deny run; its PreToolUse hook imports, unchecked, the module that "
             "CONTEXT_MODE_SECURITY_BUNDLE_PATH names, so whoever sets that variable runs code and switches its "
             "deny rules off; from 1.0.164 on a file tool can be led outside the project it is held to; and text "
             "it takes from a session's events is given to the model again as if it were instructions",
             "https://www.vulncheck.com/advisories/"
             "context-mode-before-2.0.0-command-deny-policy-bypass-via-unset-claude-project-dir"),
    # Reviewed in GitHub's database ("< 0.22.6", patched 0.22.6; read 2026-12-15).
    Advisory(NPM, "@bytebase/dbhub", None, "0.22.6", "GHSA-j656-3hf2-fvjc",
             "its read-only check reads '--' as the start of a comment where MySQL and MariaDB do not, so a "
             "statement that changes data runs after it under a read-only setting",
             "https://github.com/advisories/GHSA-j656-3hf2-fvjc"),
    # Unreviewed in GitHub's database, which names no package (2026-12-15); the text says "before 0.6.2", the
    # repository is GreptimeTeam/greptimedb-mcp-server, and PyPI has a package of that name whose newest
    # release is 0.6.2.
    Advisory(PYPI, "greptimedb-mcp-server", None, "0.6.2", "CVE-2026-144452 (GHSA-f634-6rhm-8j48)",
             "its read-only mode can be passed by hiding statements behind comment markers inside SQL string "
             "literals, so execute_sql runs INSERT, DELETE or DROP statements stacked after a query",
             "https://github.com/advisories/GHSA-f634-6rhm-8j48"),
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
        "@modelcontextprotocol/inspector-cli",
        "mcp-remote",
        "@playwright/mcp",
        "@upstash/context7-mcp",
        "@notionhq/notion-mcp-server",
        "firecrawl-mcp",
        "@supabase/mcp-server-supabase",
        "chrome-devtools-mcp",
        "@browsermcp/mcp",
        "@stripe/mcp",
        "mcp-fetch-server",
        "n8n-mcp",
    ),
    PYPI: (
        "mcp-server-git",
        "mcp-server-fetch",
        "mcp-server-time",
        "mcp-server-sqlite",
        "fastmcp",
        "mcp-proxy",
    ),
}

# Legitimate packages that happen to be one edit from a POPULAR name: never reported as typosquats.
LOOKALIKES_OK: dict[str, frozenset[str]] = {
    NPM: frozenset(),
    PYPI: frozenset(),
}

# Names shorter than this are not compared: too many real packages are one edit apart.
MIN_TYPOSQUAT_CHARS = 6


# ---- the agent hosts themselves ---------------------------------------------------------------------
#
# Advisories of the programs that run the agent, by the first version with the fix. doctor never starts
# them, so a version is judged only when the operator gives it (--claude-code-version, --cursor-version);
# the Docker MCP Gateway runs as a server entry, whose version cannot be read from the entry at all.
# Left out until a primary source gives a fixed version: CVE-2026-19592 in Codex (only an aggregator
# names 0.131.0).

CLAUDE_CODE = "claude-code"
CURSOR = "cursor"
DOCKER_MCP_GATEWAY = "docker-mcp-gateway"

HOST_TITLES = {CLAUDE_CODE: "Claude Code", CURSOR: "Cursor", DOCKER_MCP_GATEWAY: "the Docker MCP Gateway"}


class HostAdvisory(NamedTuple):
    host: str  # CLAUDE_CODE, CURSOR or DOCKER_MCP_GATEWAY
    fixed: tuple[int, int, int]  # the first version with the fix
    ids: str
    summary: str  # what an older version does, for the operator
    source: str
    condition: str = ""  # when it matters, where only some setups are exposed


HOST_ADVISORIES: tuple[HostAdvisory, ...] = (
    HostAdvisory(CLAUDE_CODE, (2, 1, 129), "GHSA-5j29-h97v-84ch (CVE-2026-103435)",
                 "its file tools follow a symbolic link at the moment they write, so a link planted in the project "
                 "makes a write land outside it",
                 "https://github.com/anthropics/claude-code/security/advisories/GHSA-5j29-h97v-84ch"),
    HostAdvisory(CLAUDE_CODE, (2, 1, 179), "GHSA-pq7j-f95f-qfcv",
                 "a plugin pinned to a commit can be installed from another commit",
                 "https://github.com/anthropics/claude-code/security/advisories/GHSA-pq7j-f95f-qfcv",
                 "where a plugin marketplace is enabled"),
    HostAdvisory(CLAUDE_CODE, (2, 1, 251), "GHSA-5xjx-9qx6-jcrv (CVE-2026-88968)",
                 "Edit checks a path and then writes it, and a symbolic link swapped in between sends the write "
                 "outside the project",
                 "https://github.com/advisories/GHSA-5xjx-9qx6-jcrv"),
    HostAdvisory(CURSOR, (3, 32, 25), "GHSA-9c7f-cw7v-hw39",
                 "an extension installed from outside its marketplace is not checked against its signature",
                 "https://github.com/cursor/cursor/security/advisories/GHSA-9c7f-cw7v-hw39"),
    HostAdvisory(DOCKER_MCP_GATEWAY, (0, 44, 1), "GHSA-qg99-jrvf-j9fh",
                 "two tool names that differ only in case are taken as one, so a tool can pass a rule written for "
                 "the other",
                 "https://github.com/docker/mcp-gateway/security/advisories/GHSA-qg99-jrvf-j9fh"),
)


def host_advisories(host: str, version: tuple[int, int, int] | None = None) -> list[HostAdvisory]:
    """The advisories of `host` that `version` is older than the fix of; every one of them when it is None."""
    return [item for item in HOST_ADVISORIES if item.host == host and (version is None or version < item.fixed)]


def newest_fix(host: str) -> tuple[int, int, int] | None:
    """The version from which none of the host's advisories counts any more."""
    return max((item.fixed for item in HOST_ADVISORIES if item.host == host), default=None)
