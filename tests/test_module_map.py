"""MODULES.md matches the code; the modules meant to load without the command line do; the package is offline and
uses the standard library only (0.72).
"""

import ast
import os
import subprocess
import sys
import unittest

import module_map
from support import ROOT

PACKAGE = ROOT / "agent_sentinel"
# Standard-library modules that open connections: no module of the package imports one, at its top or in a function.
NETWORK_MODULES = ("socket", "_socket", "ssl", "_ssl", "http", "urllib.request", "urllib.error", "ftplib", "smtplib",
                   "poplib", "imaplib", "telnetlib", "xmlrpc", "socketserver", "asyncio", "webbrowser")
# The one exception, and all it may use: the record that starts an audit log names the machine
# (socket.gethostname(), a local name; no connection is opened).
NETWORK_EXCEPTIONS = {("audit_chain", "socket"): {"gethostname"}}
# CPython's built-in hash modules, whose names changed between versions (digests.py imports the one there is):
# sys.stdlib_module_names of one version does not hold the others'.
VERSIONED_HASH_MODULES = {"_sha2", "_sha256", "_sha512", "_sha1", "_md5", "_sha3", "_blake2"}


def fresh_python(code):
    """Run code in a fresh interpreter that imports this checkout's package; its stdout."""
    environment = dict(os.environ, PYTHONPATH=str(ROOT))
    result = subprocess.run([sys.executable, "-B", "-c", code], cwd=ROOT, capture_output=True, text=True,
                            timeout=180, env=environment)
    if result.returncode != 0:
        raise AssertionError(result.stderr)
    return result.stdout.strip()


def module_names():
    return sorted(path.stem for path in PACKAGE.glob("*.py"))


class TheMap(unittest.TestCase):
    def test_modules_md_is_what_the_generator_writes(self):
        written = (ROOT / "MODULES.md").read_bytes().decode("utf-8")
        self.assertEqual(written, module_map.text(),
                         "MODULES.md is out of date: run python tests/module_map.py --write")

    def test_every_module_is_in_the_map_and_in_one_named_group(self):
        names = set(module_names())
        self.assertEqual(set(module_map.imports()), names)
        text = module_map.text()
        for name in names:
            with self.subTest(module=name):
                self.assertIsNotNone(module_map.group_of(name), f"{name} is in no group of tests/module_map.py")
                self.assertIn(f"| `{name}` |", text)

    def test_the_named_modules_exist(self):
        self.assertLessEqual(set(module_map.NO_COMMAND_LINE), set(module_names()))


class LoadWithoutTheCommandLine(unittest.TestCase):
    def test_no_cli_module_is_loaded(self):
        code = ("import importlib, sys\n"
                f"for name in {list(module_map.NO_COMMAND_LINE)!r}:\n"
                "    importlib.import_module('agent_sentinel.' + name)\n"
                "print(sorted(m for m in sys.modules if m.startswith(('agent_sentinel.cli_', 'agent_sentinel.__main__'))))\n")
        self.assertEqual(fresh_python(code), "[]")

    def test_the_moved_names_are_one_class_and_one_function(self):
        from agent_sentinel import cli_common, errors, jsonutil
        self.assertIs(cli_common.CommandError, errors.CommandError)
        self.assertIs(cli_common.strict_json, jsonutil.strict_json)
        with self.assertRaises(errors.CommandError):
            jsonutil.strict_json('{"a": 1, "a": 2}', "x.json")


def imported_names(path):
    """Every module name a file imports with an absolute import, at its top or anywhere inside it."""
    names = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.append(node.module)
    return names


class OfflineAndStandardLibraryOnly(unittest.TestCase):
    """NFR-1 and NFR-2, as far as the code shows them: what the package imports."""

    def test_no_module_imports_a_network_module(self):
        for path in sorted(PACKAGE.glob("*.py")):
            for name in imported_names(path):
                if not any(name == bad or name.startswith(bad + ".") for bad in NETWORK_MODULES):
                    continue
                with self.subTest(module=path.stem, imports=name):
                    allowed = NETWORK_EXCEPTIONS.get((path.stem, name))
                    self.assertIsNotNone(allowed, f"{path.stem} imports {name}")
                    used = {node.attr for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
                            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                            and node.value.id == name}
                    self.assertEqual(used, allowed, f"{path.stem} uses more of {name} than {sorted(allowed)}")

    def test_loading_every_module_loads_no_network_module(self):
        code = ("import importlib, sys\n"
                f"for name in {[name for name in module_names() if name not in ('__init__', '__main__')]!r}:\n"
                "    importlib.import_module('agent_sentinel.' + name)\n"
                f"bad = {list(NETWORK_MODULES)!r}\n"
                "print(sorted(m for m in sys.modules if any(m == b or m.startswith(b + '.') for b in bad)))\n")
        self.assertEqual(fresh_python(code), "[]")

    def test_every_import_is_of_the_standard_library_or_the_package(self):
        allowed = set(sys.stdlib_module_names) | {"agent_sentinel"} | VERSIONED_HASH_MODULES
        for path in sorted(PACKAGE.glob("*.py")):
            for name in imported_names(path):
                with self.subTest(module=path.stem, imports=name):
                    self.assertIn(name.split(".")[0], allowed)

    def test_the_package_declares_no_dependency(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("\ndependencies = []\n", text)
        self.assertNotIn("optional-dependencies", text)


if __name__ == "__main__":
    unittest.main()
