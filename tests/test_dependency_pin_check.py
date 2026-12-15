import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dependency_pin_check as D
from helpers import rpc, call, data, text, is_error


def codes(findings, code):
    return [f["package"] for f in findings if f["code"] == code]


REQ = """# comment
requests==2.31.0
flask>=2.0
numpy
django==4.*
Pillow~=10.0 ; python_version > "3.8"
git+https://example.com/org/repo.git#egg=fakepkg
-e ./local
requests==2.30.0
pytest==8.0.0
-r other.txt
--index-url https://example.com/simple
colorama==0.4.6 \\
    --hash=sha256:abc
"""


class Requirements(unittest.TestCase):
    def test_classification(self):
        f, st = D.check_requirements_text(REQ)
        self.assertEqual(codes(f, "ranged"), ["flask", "Pillow"])
        self.assertEqual(codes(f, "unpinned"), ["numpy"])
        self.assertEqual(codes(f, "wildcard"), ["django"])
        self.assertEqual(len(codes(f, "url-dependency")), 2)
        self.assertEqual(codes(f, "duplicate"), ["requests"])
        self.assertEqual(codes(f, "dev-in-prod"), ["pytest"])
        self.assertEqual(codes(f, "include"), [""]); self.assertEqual(codes(f, "custom-index"), [""])
        self.assertEqual(st["pinned"], 4)  # requests x2, pytest, colorama

    def test_dev_file_not_flagged_and_markers_duplicate(self):
        f, _ = D.check_requirements_text("pytest==8.0\n", "requirements-dev.txt")
        self.assertEqual(codes(f, "dev-in-prod"), [])
        f, _ = D.check_requirements_text('a==1; os_name=="nt"\na==1; os_name=="posix"\n')
        self.assertEqual(codes(f, "duplicate"), []); self.assertEqual(codes(f, "duplicate-different-markers"), ["a"])

    def test_name_normalisation_duplicate(self):
        f, _ = D.check_requirements_text("My_Pkg==1\nmy-pkg==1\n")
        self.assertEqual(len(codes(f, "duplicate")), 1)

    def test_empty_and_garbage(self):
        f, st = D.check_requirements_text("\n# only comments\n")
        self.assertEqual((f, st["total"]), ([], 0))
        f, _ = D.check_requirements_text("!!!bad line\n")
        self.assertEqual(f[0]["code"], "unparsed")


class Pyproject(unittest.TestCase):
    def test_pep621_and_poetry(self):
        toml = '''
[project]
name = "x"
dependencies = ["requests>=2", "rich==13.0.0", "pytest==8.0.0"]
[project.optional-dependencies]
dev = ["pytest>=8"]
[tool.poetry.dependencies]
python = "^3.10"
httpx = "^0.27"
fakepkg = {git = "https://example.com/fake.git"}
star = "*"
exact = "1.2.3"
[tool.poetry.group.dev.dependencies]
black = "^24"
'''
        f, st, has = D.check_pyproject_text(toml)
        self.assertTrue(has)
        self.assertIn("requests", codes(f, "ranged")); self.assertIn("httpx", codes(f, "ranged"))
        self.assertEqual(codes(f, "dev-in-prod"), ["pytest"])
        self.assertEqual(codes(f, "git-unpinned"), ["fakepkg"]); self.assertEqual(codes(f, "wildcard"), ["star"])
        self.assertEqual(st["pinned"], 3)

    def test_invalid_toml(self):
        with self.assertRaises(ValueError): D.check_pyproject_text("[broken")


class PackageJson(unittest.TestCase):
    PJ = json.dumps({"dependencies": {"left-pad": "1.3.0", "lodash": "^4.17.0", "star": "*", "gitdep": "github:example/fake", "pinned-git": "github:example/fake#abc123",
                                      "eslint": "8.0.0", "@types/node": "20.1.0", "web": "latest"},
                     "devDependencies": {"lodash": "4.17.21", "jest": "~29.0.0"}, "peerDependencies": {"react": ">=17"}})

    def test_flags(self):
        f, st, has = D.check_package_json_text(self.PJ)
        self.assertTrue(has)
        self.assertEqual(codes(f, "ranged"), ["lodash", "jest"])
        self.assertEqual(sorted(codes(f, "wildcard")), ["star", "web"])
        self.assertEqual(sorted(codes(f, "url-dependency")), ["gitdep", "pinned-git"])
        self.assertEqual(codes(f, "git-unpinned"), ["gitdep"])
        self.assertEqual(codes(f, "duplicate"), ["lodash"])
        self.assertEqual(sorted(codes(f, "dev-in-prod")), ["@types/node", "eslint"])
        self.assertNotIn("react", [x["package"] for x in f])

    def test_duplicate_json_keys_and_invalid(self):
        f, _, _ = D.check_package_json_text('{"dependencies": {"a": "1.0.0", "a": "2.0.0"}}')
        self.assertEqual(codes(f, "duplicate"), ["a"])
        for bad in ("{", "[]"):
            with self.assertRaises(ValueError): D.check_package_json_text(bad)


class Project(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.d = os.path.realpath(self.tmp.name)
        self.old = os.environ.get("MCP_ROOT"); os.environ["MCP_ROOT"] = self.d
    def tearDown(self):
        if self.old is None: os.environ.pop("MCP_ROOT", None)
        else: os.environ["MCP_ROOT"] = self.old
        self.tmp.cleanup()
    def w(self, n, c):
        with open(os.path.join(self.d, n), "w") as f: f.write(c)

    def test_lockfile_logic(self):
        self.w("package.json", '{"dependencies": {"a": "^1.0.0"}}')
        self.assertIn("missing-lockfile", [x["code"] for x in D.check_project(".")["findings"]])
        self.w("package-lock.json", "{}")
        r = D.check_project(".")
        self.assertNotIn("missing-lockfile", [x["code"] for x in r["findings"]]); self.assertEqual(r["lockfiles_found"], ["package-lock.json"])

    def test_fully_pinned_requirements_need_no_lock(self):
        self.w("requirements.txt", "a==1.0\nb==2.0\n")
        self.assertNotIn("missing-lockfile", [x["code"] for x in D.check_project(".")["findings"]])
        self.w("requirements.txt", "a==1.0\nb\n")
        self.assertIn("missing-lockfile", [x["code"] for x in D.check_project(".")["findings"]])

    def test_paths_sandboxed_and_empty(self):
        with self.assertRaises(ValueError): D.check_requirements("../etc/passwd")
        with self.assertRaises(ValueError): D.check_requirements("missing.txt")
        self.assertEqual(D.check_project(".")["findings"][0]["code"], "nothing-found")


class Protocol(Project):
    def test_end_to_end(self):
        self.w("requirements.txt", "flask>=2\n")
        out = rpc("dependency_pin_check.py", [call("check_requirements", {"path": "requirements.txt"}), call("check_project", {}), call("check_pyproject", {"path": "nope.toml"})], {"MCP_ROOT": self.d})
        self.assertEqual(data(out[2])["finding_counts"], {"ranged": 1}); self.assertIn("requirements.txt", data(out[3])["files_checked"]); self.assertTrue(is_error(out[4]))


if __name__ == "__main__":
    unittest.main()
