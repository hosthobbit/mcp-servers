import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import licence_check as lc
from helpers import rpc, call, data, is_error

MIT = """MIT License

Copyright (c) 2026 Example Person

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software.

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.
"""
APACHE = "                                 Apache License\n                           Version 2.0, January 2004\n   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION\n"
GPL3 = "                    GNU GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007\n"
GPL2 = "GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991\n"
LGPL3 = "GNU LESSER GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n"
ISC = "ISC License\nPermission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice appear.\n"
BSD = ("Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:\n"
       "1. Redistributions of source code must retain the above copyright notice.\n2. Redistributions in binary form must reproduce the above copyright notice.\n")
BSD3 = BSD + "3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software.\n"
MPL = "Mozilla Public License Version 2.0\n==================================\n"
UNL = "This is free and unencumbered software released into the public domain.\n"


class Identify(unittest.TestCase):
    def test_fingerprints(self):
        for text, want in [(MIT, "MIT"), (APACHE, "Apache-2.0"), (GPL3, "GPL-3.0"), (GPL2, "GPL-2.0"), (LGPL3, "LGPL-3.0"), (ISC, "ISC"), (BSD, "BSD-2-Clause"),
                           (BSD3, "BSD-3-Clause"), (MPL, "MPL-2.0"), (UNL, "Unlicense"), ("GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007", "AGPL-3.0"),
                           ("GNU LESSER GENERAL PUBLIC LICENSE\nVersion 2.1, February 1999", "LGPL-2.1")]:
            self.assertEqual(lc.identify_text(text)["spdx"], want, want)

    def test_unknown_and_notice_and_bad(self):
        self.assertIsNone(lc.identify_text("All rights reserved. Do not copy.")["spdx"])
        r = lc.identify_text("This program is free software: you can redistribute it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License")
        self.assertEqual((r["spdx"], r["confidence"]), ("GPL-3.0", "medium"))
        for bad in ["", "   ", None, 5, "x" * (lc.MAX_LICENCE_BYTES + 1)]:
            with self.assertRaises(ValueError, msg=str(bad)[:10]):
                lc.identify_text(bad)


class Spdx(unittest.TestCase):
    def test_info(self):
        r = lc.spdx_info("MIT")["licences"][0]
        self.assertEqual(r["category"], "permissive"); self.assertIn("not legal advice", lc.spdx_info("MIT")["disclaimer"].lower())
        g = lc.spdx_info("gpl-3.0-or-later")["licences"][0]
        self.assertEqual(g["id"], "GPL-3.0"); self.assertIn("or-later", g["variant"]); self.assertEqual(g["copyleft"], "strong")
        e = lc.spdx_info("MIT OR Apache-2.0")
        self.assertEqual([x["id"] for x in e["licences"]], ["MIT", "Apache-2.0"]); self.assertIn("OR", e["expression_note"])
        self.assertFalse(lc.spdx_info("MIT AND Weird-1.0")["licences"][1]["known"])
        for bad in ["", "Totally-Fake", 7]:
            with self.assertRaises(ValueError, msg=str(bad)):
                lc.spdx_info(bad)


class Project(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.d = self.tmp.name; os.environ["MCP_ROOT"] = self.d

    def tearDown(self):
        os.environ.pop("MCP_ROOT", None); self.tmp.cleanup()

    def w(self, rel, content):
        p = os.path.join(self.d, rel); os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(content)

    def rules(self, **kw):
        return {i["rule"] for i in lc.check_project(".", **kw)["issues"]}

    def test_no_licence_at_all(self):
        self.w("README.md", "hi")
        self.assertIn("no-licence", self.rules())

    def test_consistent_project(self):
        self.w("LICENSE", MIT)
        self.w("package.json", json.dumps({"name": "x", "license": "MIT"}))
        self.w("pyproject.toml", '[project]\nname = "x"\nlicense = "MIT"\n')
        self.w("Cargo.toml", '[package]\nname = "x"\nversion = "0.1.0"\nlicense = "MIT OR Apache-2.0"\n')
        r = lc.check_project(".")
        self.assertEqual(r["licence_files"][0]["spdx"], "MIT")
        self.assertEqual({d["source"]: d["value"] for d in r["declared"]}, {"package.json": "MIT", "pyproject.toml": "MIT", "Cargo.toml": "MIT OR Apache-2.0"})
        self.assertIn("manifests-disagree", {i["rule"] for i in r["issues"]})  # Cargo says dual, others say MIT only

    def test_conflict_and_missing(self):
        self.w("LICENSE", GPL3); self.w("package.json", json.dumps({"license": "MIT"}))
        self.assertIn("file-vs-declaration", self.rules())
        self.w("LICENSE", MIT); self.w("package.json", json.dumps({"name": "x"}))
        got = self.rules()
        self.assertIn("not-declared", got); self.assertNotIn("file-vs-declaration", got)
        os.remove(os.path.join(self.d, "LICENSE")); self.w("package.json", json.dumps({"license": "ISC"}))
        self.assertIn("no-licence-file", self.rules())
        self.w("LICENSE", "custom words only"); self.assertIn("unrecognised-licence-file", self.rules())
        self.w("LICENSE.md", MIT); self.w("package.json", json.dumps({"license": "UNLICENSED", "private": True}))
        self.assertIn("unlicensed-declared", self.rules())

    def test_good_project_ok_and_formats(self):
        self.w("LICENSE-MIT", MIT); self.w("LICENSE-APACHE", APACHE)
        self.w("Cargo.toml", '[package]\nname = "x"\nlicense = "MIT OR Apache-2.0"\n')
        r = lc.check_project(".")
        self.assertTrue(r["ok"], r["issues"]); self.assertEqual(len(r["licence_files"]), 2)
        self.w("package.json", json.dumps({"license": "MIT OR Apache-2.0"})); self.w("pyproject.toml", '[project]\nclassifiers = ["License :: OSI Approved :: MIT License"]\n')
        self.assertEqual({d["source"]: d["value"] for d in lc.check_project(".")["declared"]}["pyproject.toml"], "MIT")
        self.w("pyproject.toml", "this is [not toml"); self.assertIn("unreadable-manifest", self.rules())

    def test_bad_path_and_protocol(self):
        for bad in ["../x", "missing"]:
            with self.assertRaises(ValueError):
                lc.check_project(bad)
        self.w("LICENSE", MIT); self.w("package.json", json.dumps({"license": "MIT"}))
        out = rpc("licence_check.py", [call("check_project", {"path": "."}), call("spdx_info", {"id": "Apache-2.0"}), call("identify_text", {"text": GPL2}),
                                        call("spdx_info", {"id": "nope-nope"}), call("check_project", {"path": "../x"})], env={"MCP_ROOT": self.d})
        self.assertTrue(data(out[2])["ok"]); self.assertTrue(data(out[3])["licences"][0]["patent_grant"]); self.assertEqual(data(out[4])["spdx"], "GPL-2.0")
        self.assertTrue(is_error(out[5])); self.assertTrue(is_error(out[6]))


if __name__ == "__main__":
    unittest.main()
