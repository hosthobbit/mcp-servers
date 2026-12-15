import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import json_tools as J
from helpers import rpc, call, data, text, is_error


class JsonTools(unittest.TestCase):
    def test_validate_error_position(self):
        r = J.validate('{\n  "a": 1,\n  "b": }')
        self.assertFalse(r["valid"]); self.assertEqual(r["line"], 3)
        self.assertTrue(J.validate('[1,2]')["valid"])

    def test_duplicate_keys(self):
        self.assertEqual(J.validate('{"a":1,"a":2}')["duplicate_keys"], ["a"])

    def test_format_minify(self):
        self.assertEqual(J.minify('{ "a" : [1, 2] }'), '{"a":[1,2]}')
        self.assertIn('\n    "a"', J.format_json('{"a":1}', indent=4))
        with self.assertRaises(ValueError):
            J.format_json('{"a":1}', indent=99)
        with self.assertRaises(ValueError):
            J.minify('{bad')

    def test_query(self):
        doc = json.dumps({"users": [{"email": "a@x.com"}, {"email": "b@x.com"}], "k.k": 5})
        r = J.query("users[*].email", doc)
        self.assertEqual([m["value"] for m in r["matches"]], ["a@x.com", "b@x.com"])
        self.assertEqual(J.query("users[-1].email", doc)["matches"][0]["path"], "$.users[1].email")
        self.assertEqual(J.query('["k.k"]', doc)["matches"][0]["value"], 5)
        self.assertEqual(J.query("nope.x", doc)["count"], 0)
        with self.assertRaises(ValueError):
            J.query("a[b]", doc)

    def test_diff(self):
        r = J.diff('{"a":1,"b":[1,2],"c":"x"}', '{"a":2,"b":[1],"d":true}')
        ops = {(d["op"], d["path"]) for d in r["differences"]}
        self.assertEqual(ops, {("changed", "$.a"), ("removed", "$.b[1]"), ("removed", "$.c"), ("added", "$.d")})
        self.assertTrue(J.diff("1", "1")["identical"])
        self.assertEqual(J.diff("1", "1.0")["count"], 1)  # int vs float type differs
        self.assertEqual(J.diff("true", "1")["count"], 1)  # bool is not int

    def test_schema(self):
        r = J.infer_schema('[{"id":1,"n":"a","t":"2024-01-02"},{"id":2.5,"n":null}]')
        item = r["items"]
        self.assertEqual(item["properties"]["id"]["type"], "number")
        self.assertEqual(item["required"], ["id", "n"])
        self.assertEqual(sorted(item["properties"]["n"]["type"]), ["null", "string"])
        self.assertNotIn("t", item["required"])

    def test_flatten_roundtrip(self):
        doc = {"a": {"b": [1, {"c": 2}], "e": {}}, "x.y": 1, "l": []}
        flat = J.flatten_tool(json.dumps(doc))
        self.assertEqual(flat["a.b[1].c"], 2); self.assertEqual(flat['["x.y"]'], 1)
        self.assertEqual(J.unflatten_tool(json.dumps(flat)), doc)
        self.assertEqual(J.flatten_tool("5"), {"$": 5})

    def test_unflatten_conflict(self):
        with self.assertRaises(ValueError):
            J.unflatten_tool('{"a": 1, "a.b": 2}')
        with self.assertRaises(ValueError):
            J.unflatten_tool('[1]')

    def test_sort_and_args(self):
        self.assertEqual(list(json.loads(J.sort_keys_tool('{"b":1,"a":{"z":1,"y":2}}'))), ["a", "b"])
        with self.assertRaises(ValueError):
            J.minify()
        with self.assertRaises(ValueError):
            J.minify("1", "x.json")

    def test_file_sandbox(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "a.json"), "w").write('{"a": 1}')
            old = os.environ.get("MCP_ROOT"); os.environ["MCP_ROOT"] = d
            try:
                self.assertEqual(J.minify(path="a.json"), '{"a":1}')
                with self.assertRaises(ValueError):
                    J.minify(path="../etc/passwd")
            finally:
                os.environ.pop("MCP_ROOT") if old is None else os.environ.update(MCP_ROOT=old)

    def test_protocol(self):
        out = rpc("json_tools.py", [{"method": "tools/list"}, call("validate", {"text": "{"}),
                                    call("query", {"text": '{"a":[1,2]}', "query": "a[*]"}), call("minify", {})])
        self.assertEqual(len(out[2]["result"]["tools"]), 9)
        self.assertFalse(data(out[3])["valid"])
        self.assertEqual(data(out[4])["count"], 2)
        self.assertTrue(is_error(out[5]))


if __name__ == "__main__":
    unittest.main()
