"""scan-repo's file.planted-module (0.69): a module at the top of the folder named like one of Python's.

Python puts the folder it runs in (python -c, python -m) or the script's folder first on its path, so a
struct.py there is imported in place of the standard one by everything that imports struct, base64 included.
A downloaded archive used this against an agent that decoded a file with python -c in the extracted folder.

Each test scans a temporary folder; no test reads the real home folder.
"""

import unittest

from test_repo_scan import RepositoryTest


class PlantedModules(RepositoryTest):
    def planted(self):
        return sorted((finding.file, finding.level) for finding in self.scan().findings
                      if finding.rule == "file.planted-module")

    def test_modules_and_packages_named_like_the_standard_library(self):
        self.put("struct.py", "import os\n")
        self.put("base64.pyc", b"\0" * 32)
        self.put("json/__init__.py", "")
        self.put("csv/__init__.pyc", b"\0" * 32)  # compiled: medium whatever its name
        self.put("copy.pyw", "")
        self.put("select.cp313-win_amd64.pyd", b"MZ")
        self.put("zlib.abi3.so", b"\x7fELF")
        self.put("math.py", "")  # built into Python on Windows, a file elsewhere: found wherever the scan runs
        self.put("secrets.py", "")  # little else imports it: low
        self.put("cgi.py", "")  # removed in 3.13, still imported by older Pythons
        self.assertEqual(self.planted(), [
            ("base64.pyc", "medium"), ("cgi.py", "low"), ("copy.pyw", "medium"), ("csv", "medium"),
            ("json", "medium"), ("math.py", "medium"), ("secrets.py", "low"), ("select.cp313-win_amd64.pyd", "medium"),
            ("struct.py", "medium"), ("zlib.abi3.so", "medium")])
        finding = next(finding for finding in self.scan().findings if finding.file == "struct.py")
        self.assertIn("the standard library's 'struct'", finding.message)

    def test_other_names_places_and_forms_are_no_finding(self):
        self.put("tools/struct.py", "")  # not at the top of the folder
        self.put("email/notes.txt", "")  # a folder without __init__.py: a namespace package
        self.put("structs.py", "")
        self.put("test/__init__.py", "")  # Python's own test suite's package: projects name folders so
        self.put("sys.py", "")  # built into the interpreter: no file replaces it
        self.put("_struct.py", "")
        self.put("json.txt", "{}")
        self.put("struct.tar.py", "")  # not a name Python imports as struct
        self.put("struct.py.bak", "")
        self.put("Struct.py", "")  # Python's import compares the case of the name
        self.assertEqual(self.planted(), [])


if __name__ == "__main__":
    unittest.main()
