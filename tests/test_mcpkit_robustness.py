"""mcpkit must survive malformed input on stdin (every server depends on it)."""
import json, os, subprocess, sys, unittest

SRV = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers")


class Robustness(unittest.TestCase):
    def run_lines(self, lines):
        r = subprocess.run([sys.executable, os.path.join(SRV, "number_words.py")],
                           input="\n".join(lines) + "\n", text=True, capture_output=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        return [json.loads(x) for x in r.stdout.splitlines()]

    def test_non_object_json_does_not_crash(self):
        out = self.run_lines(["[]", "123", '"x"', "null", "not json",
                              '{"jsonrpc":"2.0","id":7,"method":"ping"}'])
        codes = [o.get("error", {}).get("code") for o in out]
        self.assertEqual(codes[:4], [-32600] * 4)
        self.assertEqual(codes[4], -32700)
        self.assertEqual(out[5], {"jsonrpc": "2.0", "id": 7, "result": {}})

    def test_object_without_method_is_an_error_not_a_crash(self):
        out = self.run_lines(['{"jsonrpc":"2.0","id":5}', '{"jsonrpc":"2.0","id":6,"method":"ping"}'])
        self.assertIn("error", out[0])
        self.assertEqual(out[-1]["id"], 6)

    def test_unknown_argument_gets_a_clean_error(self):
        out = self.run_lines(['{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"to_words","arguments":{"number":5,"bogus":1}}}'])
        res = out[0]["result"]
        self.assertTrue(res.get("isError"))
        text = res["content"][0]["text"]
        self.assertIn("Unknown argument", text)
        self.assertNotIn("TypeError", text)


if __name__ == "__main__":
    unittest.main()
