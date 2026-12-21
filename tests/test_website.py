"""The website in docs/ stays in step with the package and keeps to its own Content-Security-Policy.

The pages are read with html.parser, and nothing is fetched. The version the site gives is
the package's, every link and every file a page names exists, nothing comes from another
origin, and the pages and site.js keep to the policy, which allows no inline code and
enforces Trusted Types. site.js asks GitHub for stats only after a click, and asks the browser
for location and Open-Meteo for weather only after a separate click. styles.css loads
only files in docs/, blurs nothing, and
declares exactly the fonts docs/fonts holds. The animations move only transform and opacity, only
where motion is allowed, stop with a real "Pause animations" button and for reduced motion, and
the words they illustrate stay readable to everyone. Nothing a visitor reads waits for the script:
what the script hides, moves or filters is hidden only once it has run, and a link to a tool's card
reaches the card whatever the filter was hiding. Without docs/ the whole module is skipped.
"""

import functools
import json
import re
import sys
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
sys.path.insert(0, str(ROOT))  # as support.py does: this module also runs as tests.test_website

from agent_sentinel import __version__  # noqa: E402

HOME, NOT_FOUND = "index.html", "404.html"
PAGES = (HOME, NOT_FOUND)
# GitHub Pages serves the site under this path, and the 404 page for a missing URL at any
# depth, so the 404 page names every file and every link by its full path.
SITE_PATH = "/agent-sentinel/"
# A <link> with one of these rels makes the browser fetch its href, or contact its origin.
LOADING_RELS = {"stylesheet", "preload", "modulepreload", "prefetch", "preconnect", "dns-prefetch",
                "icon", "apple-touch-icon", "mask-icon", "manifest"}
# Attributes that hold the ids of other elements of the same page.
ID_LISTS = ("aria-labelledby", "aria-describedby", "aria-controls", "aria-owns", "for", "data-tab")
SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
CSP = "content-security-policy"
# What Trusted Types and the policy refuse: HTML written from a string, and code run from one.
UNSAFE_IN_SCRIPT = {
    "innerHTML": re.compile(r"innerHTML"),
    "outerHTML": re.compile(r"outerHTML"),
    "insertAdjacentHTML": re.compile(r"insertAdjacentHTML"),
    "document.write": re.compile(r"\bdocument\s*\.\s*write"),
    "eval(": re.compile(r"\beval\s*\("),
    "new Function": re.compile(r"\bnew\s+Function\b"),
    "DOMParser": re.compile(r"\bDOMParser\b"),
    "createContextualFragment": re.compile(r"createContextualFragment"),
    "srcdoc": re.compile(r"\bsrcdoc\b"),
    "setHTMLUnsafe, parseHTMLUnsafe": re.compile(r"HTMLUnsafe"),
    "a timer given a string": re.compile(r"\bset(?:Timeout|Interval)\s*\(\s*['\"`]"),
}
# Where the home page may fetch from: itself, GitHub's API and Open-Meteo. Both services need a
# separate choice by the visitor. The 404 page, which also runs site.js, may fetch nothing.
CONNECT_SRC = ["'self'", "https://api.github.com", "https://api.open-meteo.com"]
ADDRESS = re.compile(r"""https?://[^\s'"`<>()\\]+""")
WEATHER_HANDLER = "addEventListener('click', function onWeatherClick("
# The checkpoint a visitor plays with: each thing an agent might try, the button that names it, and how it ends.
SCENARIOS = (("allowed", "Read my notes", "Allowed"), ("asks", "Delete a file", "Asks you"),
             ("blocked", "Email my keys to a stranger", "Blocked"),
             ("withheld", "A web page with a hidden instruction", "Withheld"))
# What the script, and only the script, puts on <html>: "js" as it starts, "motion" while things may move.
SCRIPT_ONLY = ("html.js ", "html.motion ", ".js ")
# Words a visitor reads that the stylesheet hides at some moment: each such rule must begin with SCRIPT_ONLY.
SHOWN_BY_SCRIPT = re.compile(r"\[data-reveal\]|\.(?:cp__step|cp__line|tline|mock__hidden|tabs__panel|tool|tools__group"
                             r"|tools__list|faq__item|story__step|card|section)(?![\w-])")
HIDING = {"display": ("none",), "visibility": ("hidden",), "opacity": ("0",)}
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
# Every directive of the pages' policy but connect-src, which differs between the two pages.
STRICT = {"default-src": ["'none'"], "script-src": ["'self'"], "style-src": ["'self'"], "img-src": ["'self'"],
          "font-src": ["'self'"], "object-src": ["'none'"], "base-uri": ["'none'"], "form-action": ["'none'"],
          "require-trusted-types-for": ["'script'"], "trusted-types": ["'none'"]}


def setUpModule():
    if not DOCS.is_dir():
        raise unittest.SkipTest("docs/ is not in this copy of the project")


class Element:
    """One element of a page: its tag, its attributes, and what it holds (elements and text)."""

    def __init__(self, tag, attrs, parent=None):
        self.tag = tag
        self.attrs = dict(attrs)
        self.parent = parent
        self.children = []

    def attr(self, name):
        """The attribute's value; "" when it is absent or has no value."""
        return self.attrs.get(name) or ""

    def classes(self):
        return self.attr("class").split()

    def walk(self):
        """This element and every element inside it, in document order."""
        yield self
        for child in self.children:
            if isinstance(child, Element):
                yield from child.walk()

    def text(self):
        return "".join(child if isinstance(child, str) else child.text() for child in self.children)


class TreeBuilder(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.document = Element("#document", [])
        self.current = self.document

    def handle_starttag(self, tag, attrs):
        element = Element(tag, attrs, self.current)
        self.current.children.append(element)
        if tag not in VOID:
            self.current = element

    def handle_startendtag(self, tag, attrs):
        self.current.children.append(Element(tag, attrs, self.current))

    def handle_endtag(self, tag):
        element = self.current
        while element is not self.document and element.tag != tag:
            element = element.parent
        if element is not self.document:
            self.current = element.parent

    def handle_data(self, data):
        self.current.children.append(data)


@functools.lru_cache(maxsize=None)
def page(name):
    """Every element of a page, in document order."""
    builder = TreeBuilder()
    builder.feed((DOCS / name).read_text(encoding="utf-8"))
    builder.close()
    return tuple(builder.document.walk())[1:]


@functools.lru_cache(maxsize=None)
def ids(name):
    return frozenset(element.attr("id") for element in page(name) if element.attr("id"))


def links(name, start):
    return [element.attr("href") for element in page(name)
            if element.tag == "a" and element.attr("href").startswith(start)]


def json_ld_blocks(name):
    return [element.text() for element in page(name)
            if element.tag == "script" and element.attr("type").lower() == "application/ld+json"]


def parsed_json_ld(name):
    """The JSON-LD blocks of a page that parse; test_every_json_ld_block_parses reports the others."""
    parsed = []
    for block in json_ld_blocks(name):
        try:
            parsed.append(json.loads(block))
        except ValueError:
            pass
    return parsed


def nodes_of_type(data, wanted):
    """Every object in parsed JSON-LD whose @type is, or includes, the wanted type."""
    if isinstance(data, dict):
        kind = data.get("@type")
        if kind == wanted or (isinstance(kind, list) and wanted in kind):
            yield data
        for value in data.values():
            yield from nodes_of_type(value, wanted)
    elif isinstance(data, list):
        for value in data:
            yield from nodes_of_type(value, wanted)


def loaded_addresses(name):
    """(tag, address) for everything the page makes the browser fetch."""
    for element in page(name):
        if element.tag == "link" and LOADING_RELS & set(element.attr("rel").lower().split()):
            yield element.tag, element.attr("href")
        for attribute in ("src", "poster"):
            if element.attr(attribute):
                yield element.tag, element.attr(attribute)
        if element.tag == "object" and element.attr("data"):
            yield element.tag, element.attr("data")


def from_another_origin(address):
    return bool(SCHEME.match(address.strip())) or "//" in address


def policies(name):
    """The page's Content-Security-Policy meta elements."""
    return [element for element in page(name) if element.attr("http-equiv").lower() == CSP]


def policy(name):
    """The page's first Content-Security-Policy meta element, or None."""
    return (policies(name) or [None])[0]


def directives(name):
    """The page's policy as {directive: [its values]}."""
    found = {}
    for part in policy(name).attr("content").split(";"):
        words = part.split()
        if words:
            found[words[0].lower()] = words[1:]
    return found


def script():
    return (DOCS / "site.js").read_text(encoding="utf-8")


def stylesheet():
    """styles.css without its comments. No string in it holds a comment marker."""
    return re.sub(r"/\*.*?\*/", " ", (DOCS / "styles.css").read_text(encoding="utf-8"), flags=re.DOTALL)


def css_rules(css):
    """(enclosing at-rules, selector, declarations) for every block of the stylesheet that holds declarations.

    The enclosing at-rules are outermost first, with their white space collapsed. A rough reader, enough for
    styles.css, whose strings hold no braces.
    """
    rules, stack, mark = [], [], 0
    for i, char in enumerate(css):
        if char == "{":
            stack.append(" ".join(css[mark:i].split()))
            mark = i + 1
        elif char == "}":
            body, prelude = css[mark:i], stack.pop() if stack else ""
            if body.strip():
                rules.append((tuple(stack), prelude, body))
            mark = i + 1
    return rules


def declarations(body):
    """{property: value} of a block's declarations."""
    found = {}
    for part in body.split(";"):
        name, colon, value = part.partition(":")
        if colon:
            found[name.strip().lower()] = " ".join(value.split())
    return found


def without_comments(source):
    """JavaScript source without its comments; strings are kept. A rough scanner, enough for site.js."""
    out, i, quote = [], 0, None
    while i < len(source):
        char = source[i]
        if quote:
            step = 2 if char == "\\" else 1
            out.append(source[i:i + step])
            i += step
            if char == quote:
                quote = None
        elif char in "'\"`":
            quote = char
            out.append(char)
            i += 1
        elif source.startswith("//", i):
            end = source.find("\n", i)
            i = len(source) if end == -1 else end
        elif source.startswith("/*", i):
            end = source.find("*/", i + 2)
            i = len(source) if end == -1 else end + 2
            out.append(" ")
        else:
            out.append(char)
            i += 1
    return "".join(out)


def braces(code, start):
    """(first, last) such that code[first:last] is the block that the first "{" at or after start opens.

    Strings are skipped, as in without_comments. A rough scanner, enough for the function of site.js it is
    used on, which holds no regular expression.
    """
    first = code.index("{", start)
    depth, quote, i = 0, None, first
    while i < len(code):
        char = code[i]
        if quote:
            if char == "\\":
                i += 1
            elif char == quote:
                quote = None
        elif char in "'\"`":
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return first, i + 1
        i += 1
    raise ValueError("the block never closes")


def weather_handler(code):
    """The span of the weather button's click handler in code, or None."""
    header = code.find(WEATHER_HANDLER)
    return None if header == -1 else braces(code, header)


def marked(name, attribute):
    """The elements of a page that carry the attribute."""
    return [element for element in page(name) if attribute in element.attrs]


def parents(element):
    """The element's ancestors, nearest first."""
    element = element.parent
    while element is not None:
        yield element
        element = element.parent


def words(element):
    """The element's text with its white space collapsed."""
    return " ".join(element.text().split())


def hidden_from_screen_readers(element):
    """Whether the element or one of its ancestors is aria-hidden."""
    return any(each.attr("aria-hidden") == "true" for each in [element, *parents(element)])


def hiding_rules():
    """(selector, declarations) of every rule outside @keyframes that hides what it selects."""
    found = []
    for enclosing, selector, body in css_rules(stylesheet()):
        if any(at.startswith("@keyframes") for at in enclosing):
            continue
        declared = declarations(body)
        if any(declared.get(name) in values for name, values in HIDING.items()):
            found.append((selector, declared))
    return found


class TheVersionTheSiteGives(unittest.TestCase):
    def test_every_json_ld_block_parses(self):
        self.assertTrue(json_ld_blocks(HOME))
        for name in PAGES:
            for number, block in enumerate(json_ld_blocks(name), 1):
                with self.subTest(page=name, block=number):
                    try:
                        json.loads(block)
                    except ValueError as error:
                        self.fail("not JSON: %s" % error)

    def test_the_software_version_is_the_package_version(self):
        applications = [node for data in parsed_json_ld(HOME) for node in nodes_of_type(data, "SoftwareApplication")]
        self.assertEqual(len(applications), 1, "one SoftwareApplication in the JSON-LD")
        self.assertEqual(applications[0].get("softwareVersion"), __version__)

    def test_the_hero_shows_the_package_version(self):
        eyebrow = next((element for element in page(HOME) if "hero__eyebrow" in element.classes()), None)
        self.assertIsNotNone(eyebrow, "the hero's eyebrow is missing")
        pill = next((element for element in eyebrow.walk() if "pill" in element.classes()), None)
        self.assertIsNotNone(pill, "the version pill is missing")
        self.assertEqual(pill.text().split()[:1], ["v" + __version__])

    def test_the_dates_the_site_gives_agree(self):
        # The page's dateModified is the sitemap's lastmod; the software's is its release date in CHANGELOG.md.
        pages = [node for data in parsed_json_ld(HOME) for node in nodes_of_type(data, "WebPage")]
        software = [node for data in parsed_json_ld(HOME) for node in nodes_of_type(data, "SoftwareApplication")]
        lastmod = re.findall(r"<lastmod>([^<]+)</lastmod>", (DOCS / "sitemap.xml").read_text(encoding="utf-8"))
        self.assertTrue(lastmod)  # the search works
        self.assertEqual([node.get("dateModified") for node in pages], lastmod)
        released = re.search(r"^## %s \((\d{4}-\d{2}-\d{2})\)" % re.escape(__version__),
                             (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.MULTILINE)
        self.assertIsNotNone(released, "CHANGELOG.md has no heading for this version")
        self.assertEqual([node.get("dateModified") for node in software], [released.group(1)])


class FirstRun(unittest.TestCase):
    def test_the_checkout_has_an_install_free_demo_and_a_policy_preview(self):
        hero = next(item for item in page(HOME) if item.attr("id") == "top")
        self.assertIn("#from-source", [item.attr("href") for item in hero.walk() if item.tag == "a"])
        quick = next(item for item in page(HOME) if item.attr("id") == "quick-start")
        source = next(item for item in quick.walk() if item.attr("id") == "from-source")
        self.assertIn("python -m agent_sentinel demo", words(source))
        # Copy buttons use textContent. Shell prompts and line wraps must stay out of it.
        commands = [item.text() for item in quick.walk() if item.tag == "pre"
                    and any("data-copy" in child.attrs for child in item.parent.walk())]
        self.assertIn("python -m agent_sentinel demo", commands)
        self.assertIn("python -m agent_sentinel check policy.example.json read_file path=notes/todo.txt", commands)
        self.assertIn("python -m pip install git+https://github.com/FarooqAzamdogar/agent-sentinel.git\n"
                      "agent-sentinel demo", commands)

    def test_the_claude_policy_preview_comes_before_changing_settings(self):
        panel = next(item for item in page(HOME) if item.attr("id") == "panel-claude-code")
        commands = [item.text() for item in panel.walk() if item.tag == "pre"]
        path = "~/.agent-sentinel/hook-policy.json"
        create = commands.index("agent-sentinel init --template claude-code --out " + path)
        preview = commands.index("agent-sentinel hook selftest --policy " + path)
        apply = next(i for i, text in enumerate(commands) if "--apply" in text)
        self.assertLess(create, preview)
        self.assertLess(preview, apply)
        self.assertIn("#tool-hook-selftest", [item.attr("href") for item in panel.walk() if item.tag == "a"])
        self.assertIn("trusted", words(panel))
        self.assertIn("git status --short", words(panel))
        self.assertIn("download", words(panel))

    def test_page_and_share_descriptions_point_to_the_same_local_demo(self):
        descriptions = [item.attr("content") for item in page(HOME) if item.tag == "meta" and
                        (item.attr("name") in ("description", "twitter:description")
                         or item.attr("property") == "og:description")]
        descriptions += [node["description"] for data in parsed_json_ld(HOME)
                         for node in nodes_of_type(data, "WebPage")]
        self.assertEqual(len(descriptions), 4)
        self.assertEqual(len(set(descriptions)), 1)
        self.assertIn("local demo", descriptions[0].lower())


class WhatThePagesPointAt(unittest.TestCase):
    def test_every_link_within_the_home_page_names_an_id_on_it(self):
        found = links(HOME, "#")
        self.assertIn("#quick-start", found)  # the search works
        self.assertEqual([link for link in found if link[1:] not in ids(HOME)], [])

    def test_every_link_from_the_404_page_into_the_home_page_names_an_id_on_it(self):
        sections = [link for link in links(NOT_FOUND, SITE_PATH) if "#" in link]
        self.assertTrue(sections)
        for link in sections:
            with self.subTest(link=link):
                address, _, fragment = link.partition("#")
                self.assertIn(address, (SITE_PATH, SITE_PATH + HOME))
                self.assertIn(fragment, ids(HOME))
        # Its own in-page links, such as the skip link, name ids on the 404 page.
        self.assertEqual([link for link in links(NOT_FOUND, "#") if link[1:] not in ids(NOT_FOUND)], [])

    def test_every_id_an_attribute_names_is_on_its_page(self):
        for name in PAGES:
            missing = []
            for element in page(name):
                named = [word for attribute in ID_LISTS for word in element.attr(attribute).split()]
                if element.tag == "use":
                    named.append(re.sub("^#", "", element.attr("href") or element.attr("xlink:href")))
                missing += [(element.tag, word) for word in named if word not in ids(name)]
            with self.subTest(page=name):
                self.assertEqual(missing, [])

    def test_every_file_a_page_loads_is_in_docs(self):
        for name in PAGES:
            for _, address in loaded_addresses(name):
                if from_another_origin(address):
                    continue  # that is test_nothing_is_loaded_from_another_origin
                with self.subTest(page=name, address=address):
                    path = re.split("[?#]", address)[0]
                    if name == NOT_FOUND:
                        self.assertTrue(path.startswith(SITE_PATH), "the 404 page names files by their full path")
                    if path.startswith(SITE_PATH):
                        path = path[len(SITE_PATH):]
                    self.assertFalse(path.startswith("/"), "outside the site")
                    file = (DOCS / path).resolve()
                    self.assertTrue(file.is_relative_to(DOCS.resolve()), "outside docs/")
                    self.assertTrue(file.is_file(), "no such file in docs/")

    def test_nothing_is_loaded_from_another_origin(self):
        for name in PAGES:
            addresses = [address for _, address in loaded_addresses(name)]
            with self.subTest(page=name):
                self.assertTrue(addresses)  # the search works
                self.assertEqual([address for address in addresses if from_another_origin(address)], [])


class TheContentSecurityPolicy(unittest.TestCase):
    def test_the_policy_comes_right_after_the_charset(self):
        for name in PAGES:
            with self.subTest(page=name):
                head = next(element for element in page(name) if element.tag == "head")
                first, second = [child for child in head.children if isinstance(child, Element)][:2]
                self.assertEqual((first.tag, first.attr("charset").lower()), ("meta", "utf-8"))
                self.assertIs(second, policy(name))
                self.assertEqual(len(policies(name)), 1)

    def test_the_policy_is_as_strict_as_ever_but_for_where_the_home_page_may_connect(self):
        for name, connect in ((HOME, CONNECT_SRC), (NOT_FOUND, ["'none'"])):
            with self.subTest(page=name):
                self.assertEqual(directives(name), dict(STRICT, **{"connect-src": connect}))

    def test_the_policy_enforces_trusted_types_and_allows_no_inline_code(self):
        for name in PAGES:
            with self.subTest(page=name):
                self.assertIsNotNone(policy(name))
                content = policy(name).attr("content")
                self.assertIn("require-trusted-types-for 'script'", content)
                self.assertNotIn("'unsafe-inline'", content)
                self.assertNotIn("'unsafe-eval'", content)

    def test_the_only_script_written_into_a_page_is_json_ld(self):
        for name in PAGES:
            inline = [element.attr("type") for element in page(name)
                      if element.tag == "script" and "src" not in element.attrs
                      and element.attr("type").lower() != "application/ld+json"]
            with self.subTest(page=name):
                self.assertEqual(inline, [])

    def test_no_style_is_written_into_a_page(self):
        for name in PAGES:
            styled = [element.tag for element in page(name) if "style" in element.attrs or element.tag == "style"]
            with self.subTest(page=name):
                self.assertEqual(styled, [])

    def test_no_element_has_an_event_handler_or_a_javascript_address(self):
        for name in PAGES:
            found = [(element.tag, attribute) for element in page(name) for attribute, value in element.attrs.items()
                     if attribute.startswith("on")
                     or re.sub(r"[\t\n\r]", "", value or "").strip().lower().startswith("javascript:")]
            with self.subTest(page=name):
                self.assertEqual(found, [])

    def test_the_script_writes_no_html_and_runs_no_strings(self):
        code = without_comments((DOCS / "site.js").read_text(encoding="utf-8"))
        self.assertIn("textContent", code)  # the comments went, the code stayed
        self.assertEqual([name for name, pattern in UNSAFE_IN_SCRIPT.items() if pattern.search(code)], [])


class TheStylesheet(unittest.TestCase):
    def test_it_loads_only_files_in_docs(self):
        css = stylesheet()
        self.assertNotIn("@import", css)
        addresses = [address for _, address in re.findall(r"""url\(\s*(['"]?)([^'")]+)\1\s*\)""", css)]
        files = [address for address in addresses if not address.startswith("#")]  # "#id": this page's SVG
        self.assertTrue(files)  # the search works
        for address in files:
            with self.subTest(address=address):
                self.assertFalse(from_another_origin(address))
                self.assertTrue((DOCS / address).is_file(), "no such file in docs/")

    def test_no_rule_blurs_or_filters_a_layer(self):
        # A blurred layer is painted again on every frame it moves; the lights are gradients.
        css = stylesheet()
        self.assertIn("radial-gradient(", css)  # the search works
        self.assertIsNone(re.search(r"filter\s*:", css))
        self.assertNotIn("blur(", css)

    def test_the_fonts_declared_preloaded_and_licensed_are_the_ones_in_docs(self):
        css = stylesheet()
        declared = re.findall(r"""src:\s*url\("(fonts/[^"]+)"\)""", css)
        self.assertEqual(sorted(declared), sorted("fonts/" + path.name for path in (DOCS / "fonts").glob("*.woff2")))
        families = {re.sub(r"\s+", "", family).lower() for family in re.findall(r'font-family:\s*"([^"]+)";', css)}
        licences = {path.stem[len("OFL-"):] for path in (DOCS / "fonts").glob("OFL-*.txt")}
        self.assertEqual(licences, families)
        for name in PAGES:
            preloaded = [element.attr("href") for element in page(name)
                         if element.tag == "link" and "preload" in element.attr("rel").split()]
            with self.subTest(page=name):
                self.assertTrue(preloaded)  # the search works
                self.assertEqual([href for href in preloaded
                                  if re.sub("^" + re.escape(SITE_PATH), "", href) not in declared], [])


class TheAnimations(unittest.TestCase):
    """The animations that show how the tool works may be stopped, and are never needed to read the page."""

    def test_the_reduced_motion_block_switches_every_animation_and_transition_off(self):
        blocks = [declarations(body) for enclosing, selector, body in css_rules(stylesheet())
                  if enclosing == ("@media (prefers-reduced-motion: reduce)",) and selector == "*, *::before, *::after"]
        self.assertEqual(len(blocks), 1, "one reduced-motion rule for every element")
        self.assertEqual(blocks[0].get("animation"), "none !important")
        self.assertEqual(blocks[0].get("transition"), "none !important")

    def test_every_animation_lives_where_motion_is_allowed_and_moves_only_transform_and_opacity(self):
        allowed = "@media screen and (prefers-reduced-motion: no-preference)"
        rules = css_rules(stylesheet())
        keyframes = [(enclosing, body) for enclosing, _, body in rules if any(at.startswith("@keyframes") for at in enclosing)]
        self.assertTrue(keyframes)  # the search works
        for enclosing, body in keyframes:
            with self.subTest(keyframes=enclosing[-1]):
                self.assertIn(allowed, enclosing)
                self.assertLessEqual(set(declarations(body)), {"transform", "opacity", "animation-timing-function"})
        started = [(enclosing, selector) for enclosing, selector, body in rules
                   if any(name in ("animation", "animation-name") and value != "none !important"
                          for name, value in declarations(body).items())]
        self.assertTrue(started)  # the search works
        self.assertEqual([selector for enclosing, selector in started if allowed not in enclosing], [])

    def test_the_pause_control_is_a_real_button_in_the_header_and_on_the_checkpoint(self):
        toggles = marked(HOME, "data-motion-toggle")
        self.assertEqual([(element.tag, element.attr("type")) for element in toggles], [("button", "button")] * 2)
        self.assertEqual([" ".join(element.text().split()) for element in toggles], ["Pause animations"] * 2)
        places = [next((ancestor for ancestor in parents(element) if ancestor.tag in ("header", "figure")), None)
                  for element in toggles]
        self.assertEqual([place.tag if place else None for place in places], ["header", "figure"])
        self.assertIn("data-checkpoint", places[1].attrs)
        # Without JavaScript nothing moves, and there is nothing to pause.
        self.assertRegex(stylesheet(), r"html:not\(\.js\)\s+\.motion-toggle\s*\{\s*display:\s*none;\s*\}")

    def test_every_page_with_lights_that_drift_has_the_pause_control_in_its_header(self):
        # The lights behind a page's first screen move for as long as it is open, so each page that has them
        # has the button that stops them: the 404 page as well as the home page.
        for name in PAGES:
            with self.subTest(page=name):
                self.assertTrue([element for element in page(name) if "light" in element.classes()])
                toggles = marked(name, "data-motion-toggle")
                self.assertTrue(toggles)
                self.assertEqual((toggles[0].tag, toggles[0].attr("type")), ("button", "button"))
                self.assertEqual(words(toggles[0]), "Pause animations")
                self.assertIn("header", [ancestor.tag for ancestor in parents(toggles[0])])

    def test_with_reduced_motion_the_pause_control_goes_and_the_checkpoint_says_why(self):
        # A visitor whose device asks for reduced motion has nothing to pause. A button that did nothing
        # when pressed is taken away by the stylesheet, and a line in the checkpoint says why it is still.
        rules = css_rules(stylesheet())
        reduced = {selector: declarations(body) for enclosing, selector, body in rules
                   if enclosing == ("@media (prefers-reduced-motion: reduce)",)}
        self.assertEqual(reduced[".motion-toggle"].get("display"), "none")
        figure = marked(HOME, "data-checkpoint")[0]
        controls = next(element for element in figure.walk() if "cp__controls" in element.classes())
        note = [element for element in controls.walk() if "cp__still" in element.classes()]
        self.assertEqual([element.tag for element in note], ["p"])
        self.assertIn("reduced motion", words(note[0]))
        self.assertNotIn("hidden", note[0].attrs)
        self.assertFalse(hidden_from_screen_readers(note[0]))
        # The line shows for reduced motion only, and only with the script: without it nothing moves at all.
        anywhere = {selector: declarations(body) for enclosing, selector, body in rules if not enclosing}
        self.assertEqual(anywhere[".cp__still"].get("display"), "none")
        self.assertEqual(reduced[".js .cp__still"].get("display"), "block")
        self.assertEqual([selector for enclosing, selector, body in rules
                          if "cp__still" in selector and declarations(body).get("display") not in (None, "none")],
                         [".js .cp__still"])

    def test_play_again_is_disabled_while_nothing_may_move(self):
        code = without_comments(script())
        first, last = braces(code, code.index("return function update("))
        body = code[first:last]
        self.assertIn("var still = !canMove || !motionAllowed();", body)
        self.assertIn("replay.disabled = still;", body)

    def test_the_pause_is_remembered_for_the_visit_only_and_never_breaks_the_page(self):
        code = without_comments(script())
        for name, writes in (("readMotionPaused", "getItem"), ("storeMotionPaused", "setItem")):
            with self.subTest(function=name):
                start = code.index("function %s(" % name)
                first, last = braces(code, start)
                body = code[first:last]
                self.assertIn("sessionStorage." + writes + "(MOTION_KEY", body)
                self.assertIn("try {", body)
        self.assertNotIn("localStorage.setItem(MOTION_KEY", code)

    def test_the_script_animates_only_transform_and_opacity(self):
        code = without_comments(script())
        self.assertEqual(len(re.findall(r"\.animate\(", code)), 1, "one place makes every animation")
        first, last = braces(code, code.index("function frame("))
        self.assertEqual(sorted(set(re.findall(r"\bkey\.(\w+)\s*=", code[first:last]))), ["easing", "opacity", "transform"])

    def test_the_drawing_is_hidden_from_screen_readers_and_its_words_are_not(self):
        figure = marked(HOME, "data-checkpoint")[0]
        self.assertEqual(figure.tag, "figure")
        stage = [element for element in figure.walk() if "cp__stage" in element.classes()]
        self.assertEqual([element.attr("aria-hidden") for element in stage], ["true"])
        for name in ("cp__picker", "cp__steps", "cp__log", "cp__controls"):
            with self.subTest(words=name):
                found = [element for element in figure.walk() if name in element.classes()]
                self.assertEqual(len(found), 1)
                self.assertFalse(hidden_from_screen_readers(found[0]))
        # Nothing a visitor can press or follow sits inside the hidden drawing.
        pressed = [element.tag for element in stage[0].walk() if element.tag in ("a", "button", "input")]
        self.assertEqual(pressed, [])
        # The old decorations are gone, not left behind without their styles.
        for gone in ("band", "led", "flow"):
            with self.subTest(gone=gone):
                self.assertEqual([element.tag for element in page(HOME) if gone in element.classes()], [])

    def test_each_thing_an_agent_might_try_has_a_button_and_its_words_outside_the_drawing(self):
        figure = marked(HOME, "data-checkpoint")[0]
        names = [name for name, _, _ in SCENARIOS]
        picks = [element for element in figure.walk() if "data-cp-pick" in element.attrs]
        self.assertEqual([element.attr("data-cp-pick") for element in picks], names)
        self.assertEqual([(element.tag, element.attr("type"), element.attr("aria-pressed")) for element in picks],
                         [("button", "button", "false")] * len(SCENARIOS))
        self.assertEqual([words(element) for element in picks], [label for _, label, _ in SCENARIOS])
        group = picks[0].parent
        self.assertEqual((group.attr("role"), bool(group.attr("aria-label"))), ("group", True))
        steps = [element for element in figure.walk() if "cp__step" in element.classes()]
        self.assertEqual([element.attr("data-cp-step") for element in steps], names)
        lines = [element for element in figure.walk() if "cp__line" in element.classes()]
        self.assertEqual([element.attr("data-cp-line") for element in lines], names)
        for (name, label, outcome), step, line in zip(SCENARIOS, steps, lines):
            with self.subTest(scenario=name):
                self.assertEqual(step.tag, "li")
                self.assertFalse(hidden_from_screen_readers(step))
                self.assertFalse(hidden_from_screen_readers(line))
                self.assertNotIn("hidden", step.attrs)
                self.assertNotIn("hidden", line.attrs)
                said = words(step)
                self.assertTrue(said.startswith(outcome + " " + label + " "), said)
                # The outcome is a word beside an icon, never a colour alone; and an explanation follows.
                badge = [element for element in step.walk() if "status" in element.classes()]
                self.assertEqual([words(element) for element in badge], [outcome])
                self.assertEqual(len([element for element in badge[0].walk() if element.tag == "svg"]), 1)
                self.assertGreater(len(said), len(outcome + label) + 40)
                self.assertTrue(words(line).startswith(("allow ", "block ")), words(line))

    def test_the_checkpoint_says_it_is_an_illustration_and_points_at_the_real_runs(self):
        figure = marked(HOME, "data-checkpoint")[0]
        caption = [element for element in figure.walk() if element.tag == "figcaption"]
        self.assertEqual(len(caption), 1)
        self.assertIn("illustration", words(caption[0]))
        self.assertEqual([element.attr("href") for element in caption[0].walk() if element.tag == "a"], ["#tools"])
        for control in ("data-cp-replay", "data-cp-next"):
            with self.subTest(control=control):
                found = [element for element in figure.walk() if control in element.attrs]
                self.assertEqual([(element.tag, element.attr("type")) for element in found], [("button", "button")])
                self.assertTrue(words(found[0]))


class WithoutTheScript(unittest.TestCase):
    """The page is written to be read. The script only adds to it, so nothing waits for the script."""

    def test_only_the_script_marks_the_page_as_scripted(self):
        for name in PAGES:
            with self.subTest(page=name):
                root = [element for element in page(name) if element.tag == "html"]
                self.assertEqual([element.attr("class") for element in root], [""])
        code = without_comments(script())
        self.assertIn("root.classList.add('js')", code)
        self.assertIn("root.classList.toggle('motion', motionAllowed())", code)

    def test_what_a_visitor_reads_is_hidden_only_by_rules_the_script_switches_on(self):
        checked = []
        for selector, declared in hiding_rules():
            for part in (part.strip() for part in selector.split(",")):
                if SHOWN_BY_SCRIPT.search(part) and "::" not in part:
                    checked.append(part)
                    with self.subTest(selector=part):
                        self.assertTrue(part.startswith(SCRIPT_ONLY), "this rule hides content with no script running")
        # The search works: what rises in as it is scrolled to, and the checkpoint's outcomes.
        self.assertIn("html.motion [data-reveal]", checked)
        self.assertIn(".js .cp__step", checked)

    def test_no_content_carries_the_hidden_attribute(self):
        # What is hidden in the markup is filled in by the script: the live figures, which need it to
        # fetch them, and the message that a search of the tools matched nothing.
        for name in PAGES:
            for element in marked(name, "hidden"):
                with self.subTest(page=name, element=element.tag + "." + element.attr("class")):
                    live = any("live" in ancestor.classes() for ancestor in parents(element))
                    self.assertTrue(live or "data-tools-none" in element.attrs)

    def test_the_menu_the_tabs_and_the_checkpoint_fall_back_to_plain_lists(self):
        css = stylesheet()
        rules = {selector: declarations(body) for enclosing, selector, body in css_rules(css) if not enclosing}
        self.assertEqual({name: rules["html:not(.js) .site-nav"].get(name) for name in ("visibility", "opacity")},
                         {"visibility": "visible", "opacity": "1"})
        # The controls that only the script answers are taken away, never the words they switch between.
        for selector in ("html:not(.js) .menu-btn", "html:not(.js) .tabs__list",
                         "html:not(.js) .cp__picker, html:not(.js) .cp__controls, html:not(.js) .cp__bar"):
            with self.subTest(selector=selector):
                self.assertEqual(rules[selector].get("display"), "none")
        for name in ("tabs__panel", "cp__step", "faq__item", "story__step"):
            with self.subTest(content=name):
                found = [element for element in page(HOME) if name in element.classes()]
                self.assertTrue(found)  # the search works
                self.assertEqual([element.attr("id") for element in found if "hidden" in element.attrs], [])

    def test_every_button_says_what_kind_it_is(self):
        # A <button> with no type submits a form; every one here is a plain button.
        for name in PAGES:
            with self.subTest(page=name):
                buttons = [element for element in page(name) if element.tag == "button"]
                self.assertTrue(buttons)  # the search works
                self.assertEqual([words(element) for element in buttons if element.attr("type") != "button"], [])

    def test_every_button_has_a_name(self):
        for name in PAGES:
            for element in (element for element in page(name) if element.tag == "button"):
                with self.subTest(page=name, button=element.attr("class")):
                    self.assertTrue(words(element) or element.attr("aria-label"))


class WhatMovesAndWhatIsLeftAlone(unittest.TestCase):
    """Small things seen in frames of the page in motion, and kept right here."""

    def setUp(self):
        self.rules = {selector: declarations(body) for enclosing, selector, body in css_rules(stylesheet())
                      if not enclosing}

    def test_the_main_button_keeps_its_label_above_the_light_its_hover_adds(self):
        # The light is a layer over the button's color. Under the label, or the label fades as it comes.
        self.assertEqual(self.rules[".btn--primary"].get("isolation"), "isolate")
        self.assertEqual(self.rules[".btn--primary::before"].get("z-index"), "-1")

    def test_the_menu_fades_in_and_goes_at_once(self):
        # A sheet that fades out is read through the page under it, and it would show for a moment whenever
        # the window was made narrower: only the open sheet has a transition.
        self.assertEqual((self.rules[".site-nav"].get("visibility"), self.rules[".site-nav"].get("opacity")),
                         ("hidden", "0"))
        self.assertNotIn("transition", self.rules[".site-nav"])
        self.assertIn("opacity", self.rules[".site-nav.is-open"].get("transition", ""))

    def test_one_outcome_of_the_checkpoint_leaves_before_the_next_arrives(self):
        leaving, arriving = self.rules[".js .cp__step"], self.rules[".js .cp__step.is-current"]
        self.assertEqual(leaving.get("transition"), "opacity var(--t1) var(--ease), transform var(--t1) var(--ease), "
                                                    "visibility 0s linear var(--t1)")
        self.assertEqual(arriving.get("transition-delay"), "var(--t1)")
        # Only the delay and the length are set there, so "transition: none" still stops it when nothing may move.
        self.assertNotIn("transition", arriving)

    def test_a_step_of_the_attack_keeps_its_number_whole_while_its_card_rises_in(self):
        self.assertEqual(self.rules["html.motion .story__step[data-reveal]"].get("opacity"), "1")
        self.assertEqual(self.rules["html.motion .story__step[data-reveal] .story__body"].get("opacity"), "0")
        self.assertEqual(self.rules["html.motion .story__step[data-reveal].is-in .story__body"].get("opacity"), "1")


class OnPaperAndInForcedColors(unittest.TestCase):
    """The page printed, and the page in a contrast theme, were rendered and mended: this keeps what was mended."""

    def within(self, at_rule):
        return [(selector.split(", "), declarations(body)) for enclosing, selector, body in css_rules(stylesheet())
                if enclosing == (at_rule,)]

    def test_paper_gets_dark_ink_whatever_the_theme(self):
        tokens = [(names, declared) for names, declared in self.within("@media print") if "--text" in declared]
        self.assertEqual(len(tokens), 1)
        names, declared = tokens[0]
        # Night without a choice, a choice of either theme, and day by the system's setting.
        self.assertEqual(names, [":root", ":root[data-theme]", ':root:not([data-theme="dark"])'])
        self.assertEqual({name: declared.get(name) for name in ("--bg", "--text", "--screen", "--screen-text")},
                         {"--bg": "#ffffff", "--text": "#15141f", "--screen": "#ffffff", "--screen-text": "#15141f"})
        ink = [declared for names, declared in self.within("@media print") if ".grad" in names]
        self.assertEqual([(each.get("background"), each.get("color")) for each in ink], [("none", "var(--link)")])

    def test_paper_leaves_out_what_is_pressed_and_shows_what_waits_to_be_picked_or_opened(self):
        printed = self.within("@media print")
        gone = [names for names, declared in printed if declared.get("display") == "none !important"]
        self.assertEqual(len(gone), 1)
        for name in (".skip-link", ".site-header", ".to-top", ".cp__picker", ".cp__stage", ".cp__controls"):
            with self.subTest(gone=name):
                self.assertIn(name, gone[0])
        shown = [names for names, declared in printed
                 if (declared.get("visibility"), declared.get("opacity")) == ("visible !important", "1 !important")]
        self.assertEqual(len(shown), 1)
        for name in ("html.motion [data-reveal]", ".js .cp__step", ".js .cp__line > *"):
            with self.subTest(shown=name):
                self.assertIn(name, shown[0])
        opened = [names for names, declared in printed if declared.get("content-visibility") == "visible"]
        self.assertEqual(opened, [[".faq__item::details-content", ".more::details-content"]])
        wrapped = [declared.get("white-space") for names, declared in printed if names == ["pre"]]
        self.assertEqual(wrapped, ["pre-wrap !important"])

    def test_forced_colors_draw_the_lines_that_were_only_a_background(self):
        forced = self.within("@media (forced-colors: active)")
        drawn = [names for names, declared in forced if declared.get("background") == "CanvasText"]
        self.assertEqual(len(drawn), 1)
        for name in (".cp__lane", ".story__rail", ".limits__list li::before", ".live__dot"):
            with self.subTest(line=name):
                self.assertIn(name, drawn[0])


class ALinkToATool(unittest.TestCase):
    """A link to a tool's card reaches the card, whatever the filter of the tools was hiding."""

    def test_every_link_to_a_tool_names_a_card_with_output_to_open(self):
        cards = {element.attr("id"): element for element in page(HOME) if "tool" in element.classes()}
        named = [address[1:] for address in links(HOME, "#tool-")]
        self.assertGreaterEqual(len(named), 9)  # the search works: the quick start alone has nine
        for name in named:
            with self.subTest(card=name):
                self.assertIn(name, cards)
                self.assertTrue([element for element in cards[name].walk() if element.tag == "details"])
                self.assertNotIn("hidden", cards[name].attrs)

    def test_the_script_shows_the_card_before_it_opens_it_and_goes_to_it(self):
        code = without_comments(script())
        first, last = braces(code, code.index("function openLinked("))
        body = code[first:last]
        # A browser does not scroll to a hidden element, so the filter is cleared first, and a card
        # that had to be shown is scrolled to by the script.
        for later in (".open = true", "scrollIntoView()"):
            with self.subTest(step=later):
                self.assertIn(later, body)
                self.assertLess(body.index("showAll()"), body.index(later))
        self.assertIn("var wasHidden = target.hidden;", body)
        first, last = braces(code, code.index("function showAll("))
        self.assertIn("input.value = ''", code[first:last])
        self.assertIn("choose('all')", code[first:last])

    def test_the_script_answers_a_click_a_change_of_address_and_the_address_the_page_opens_with(self):
        code = without_comments(script())
        # A click on a link whose card the address already names brings no hashchange, so the click
        # itself is answered. Nothing is prevented: the browser still follows the link.
        click = code.index("""closest('a[href^="#tool-"]')""")
        first, last = braces(code, code.rindex("addEventListener('click'", 0, click))
        self.assertIn("openLinked(linked(link.getAttribute('href')))", code[first:last])
        self.assertNotIn("preventDefault", code[first:last])
        self.assertRegex(code, r"addEventListener\('hashchange', function \(\) \{\s*"
                               r"openLinked\(linked\(window\.location\.hash\)\);")
        self.assertRegex(code, r"apply\(\);\s*openLinked\(linked\(window\.location\.hash\)\);")


class WhatThePageFetchesAndWhen(unittest.TestCase):
    def test_the_home_page_may_connect_only_to_itself_github_and_open_meteo(self):
        self.assertEqual(directives(HOME).get("connect-src"), CONNECT_SRC)

    def test_the_404_page_may_connect_nowhere(self):
        self.assertEqual(directives(NOT_FOUND).get("connect-src"), ["'none'"])

    def test_every_address_in_the_script_is_on_an_origin_the_page_may_connect_to(self):
        # Comments included. And every origin the policy allows is one the script uses.
        found = ADDRESS.findall(script())
        origins = tuple(origin + "/" for origin in CONNECT_SRC[1:])
        self.assertEqual([address for address in found if not address.startswith(origins)], [])
        unused = [origin for origin in origins if not any(address.startswith(origin) for address in found)]
        self.assertEqual(unused, [])

    def test_github_is_asked_only_inside_the_stats_buttons_click_handler(self):
        code = without_comments(script())
        header = "button.addEventListener('click', function onStatsClick("
        self.assertIn(header, code)
        start, end = braces(code, code.index(header))
        calls = [match.start() for match in re.finditer(r"\baskGitHub\(", code)
                 if not code[:match.start()].endswith("function ")]
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(start < call < end for call in calls))
        self.assertEqual(len(re.findall(r"\bonStatsClick\b", code)), 1)
        # All requests, including GitHub's, go through getJson's cookie and referrer protections.
        self.assertEqual(code.count("window.fetch("), 1)
        self.assertIn("init.credentials = 'omit'", code)
        self.assertIn("init.referrerPolicy = 'no-referrer'", code)

    def test_bad_github_cache_entries_are_validated_before_lookup_and_reuse(self):
        # A cache entry is JSON too. Arrays and objects in status or conclusion must never become keys
        # in the status lookup, even if they would stringify to an allowed state (or fail to stringify).
        code = without_comments(script())
        start, end = braces(code, code.index("function readRun("))
        reader = code[start:end]
        lookup = reader.index("has(table, state)")
        self.assertIn("typeof run.status !== 'string'", reader[:lookup])
        self.assertIn("typeof state !== 'string'", reader[:lookup])
        start, end = braces(code, code.index("function askGitHub("))
        cache = code[start:end]
        self.assertLess(cache.index("keep(cached.data)"), cache.index("return Promise.resolve("))
        self.assertIn("cached.limited === true", cache)

    def test_the_location_and_the_weather_are_asked_for_only_after_a_click(self):
        # The weather button's click handler is a named function expression, a name that exists only
        # inside it, passed straight to addEventListener('click', ...). Everything that touches the
        # location or names Open-Meteo lies inside it, and the script never clicks or sends an event
        # itself, so none of it can run before the visitor clicks.
        code = without_comments(script())
        span = weather_handler(code)
        self.assertIsNotNone(span, "the weather button's click handler is missing")
        for word in ("geolocation", "getCurrentPosition", "api.open-meteo.com"):
            places = [match.start() for match in re.finditer(re.escape(word), code)]
            with self.subTest(word=word):
                self.assertTrue(places)  # the search works
                self.assertEqual([place for place in places if not span[0] < place < span[1]], [])
        self.assertEqual(len(re.findall(r"\bonWeatherClick\b", code)), 1, "the handler is used by name")
        self.assertIsNone(re.search(r"watchPosition|\.click\b|dispatchEvent", code))

    def test_the_weather_handler_keeps_the_location_nowhere(self):
        code = without_comments(script())
        first, last = weather_handler(code)
        handler = code[first:last]
        # The address carries the location, so the HTTP cache must not keep the answer under it.
        self.assertIn("cache: 'no-store'", handler)
        self.assertIsNone(re.search(r"Storage|cookie|indexedDB|caches\.|Cached|askGitHub", handler))
        self.assertIn("toFixed(2)", handler)  # two decimals, about 1 km

    def test_the_script_says_what_it_fetches(self):
        opening = script().split("*/", 1)[0]
        for host in ("api.github.com", "api.open-meteo.com"):
            with self.subTest(host=host):
                self.assertIn(host, opening)
        self.assertNotIn("no network requests", opening)


class TheLivePanel(unittest.TestCase):
    def test_it_is_hidden_without_javascript(self):
        styles = (DOCS / "styles.css").read_text(encoding="utf-8")
        self.assertRegex(styles, r"html:not\(\.js\)\s+\.live\s*\{\s*display:\s*none;\s*\}")
        self.assertEqual(len([element for element in page(HOME) if "live" in element.classes()]), 1)

    def test_github_choice_is_described_and_status_updates_are_announced(self):
        buttons = marked(HOME, "data-stats-button")
        self.assertEqual([item.tag for item in buttons], ["button"])
        self.assertIn("GitHub", words(buttons[0]))
        self.assertTrue(buttons[0].attr("aria-describedby"))
        note = next(item for item in page(HOME) if item.attr("id") == buttons[0].attr("aria-describedby"))
        for phrase in ("GitHub", "only after", "10 minutes"):
            self.assertIn(phrase, words(note))
        self.assertEqual([(item.attr("role"), item.attr("aria-atomic")) for item in marked(HOME, "data-stats-wait")],
                         [("status", "true")])

    def test_the_weather_answer_is_announced_and_the_clock_is_not(self):
        answers = marked(HOME, "data-weather-out")
        self.assertEqual([(element.attr("aria-live"), element.attr("aria-atomic")) for element in answers],
                         [("polite", "true")])
        clocks = marked(HOME, "data-clock")
        self.assertEqual(len(clocks), 1)
        around = list(clocks[0].walk())
        element = clocks[0].parent
        while element is not None:
            around.append(element)
            element = element.parent
        self.assertEqual([element.tag for element in around if "aria-live" in element.attrs], [])

    def test_the_weather_button_says_what_is_sent_and_where(self):
        buttons = marked(HOME, "data-weather-button")
        self.assertEqual([element.tag for element in buttons], ["button"])
        note = [element for element in page(HOME) if element.attr("id") == buttons[0].attr("aria-describedby")]
        self.assertEqual(len(note), 1, "the button is described by the privacy note")
        words = " ".join(note[0].text().split())
        for phrase in ("Open-Meteo", "only after you click", "about 1 km", "not stored"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, words)

    def test_its_links_go_to_the_repository_and_open_safely(self):
        # site.js only lets a test run's page through if it lies under the stars link's address.
        self.assertEqual([element.attr("href") for element in marked(HOME, "data-stats-repo")],
                         ["https://github.com/FarooqAzamdogar/agent-sentinel"])
        section = next(element for element in page(HOME) if "live" in element.classes())
        outward = [element for element in section.walk()
                   if element.tag == "a" and from_another_origin(element.attr("href"))]
        self.assertTrue(outward)  # the search works
        self.assertEqual([element.attr("href") for element in outward
                          if "noopener" not in element.attr("rel").split()], [])


if __name__ == "__main__":
    unittest.main()
