import base64, json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import encode_decode as E
from helpers import rpc, call, data, text, is_error


def jwt(h, p, sig="c2ln"):
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{b(h)}.{b(p)}.{sig}"


class EncodeDecode(unittest.TestCase):
    def test_roundtrip_all(self):
        for sch in E.SCHEMES:
            src = "Hello, wörld & <co>! 100%"
            if sch == "punycode":
                src = "bücher.example"
            enc = E.encode(sch, src)
            dec = E.decode(sch, enc)
            self.assertEqual(dec["text"], src, sch)

    def test_known_values(self):
        self.assertEqual(E.encode("base64", "hi"), "aGk=")
        self.assertEqual(E.encode("hex", "hi"), "6869")
        self.assertEqual(E.encode("url", "a b/c"), "a%20b%2Fc")
        self.assertEqual(E.encode("url_form", "a b"), "a+b")
        self.assertEqual(E.encode("punycode", "bücher.de"), "xn--bcher-kva.de")
        self.assertEqual(E.encode("rot13", "Hello"), "Uryyb")
        self.assertEqual(E.encode("html", "<a href=\"x\">&"), "&lt;a href=&quot;x&quot;&gt;&amp;")
        self.assertEqual(E.decode("html", "&eacute;&#65;")["text"], "éA")

    def test_decode_leniency_and_binary(self):
        self.assertEqual(E.decode("base64", "aGk")["text"], "hi")          # missing padding
        self.assertEqual(E.decode("base64", "aG\nk=")["text"], "hi")       # whitespace
        self.assertEqual(E.decode("hex", "0x68:69")["text"], "hi")
        r = E.decode("base64", base64.b64encode(b"\xff\xfe\x00").decode())
        self.assertTrue(r["binary"]); self.assertEqual(r["hex_preview"], "fffe00")

    def test_bad_input(self):
        for sch, bad in [("hex", "zz"), ("base64", "a$$$"), ("base32", "1!"), ("ascii85", "\x01\x02~"), ("url", "%ff")]:
            with self.assertRaises(ValueError, msg=sch):
                E.decode(sch, bad)
        with self.assertRaises(ValueError):
            E.encode("nope", "x")
        with self.assertRaises(ValueError):
            E.encode("base64", "x" * 2000000)

    def test_jwt(self):
        r = E.jwt_decode_tool(jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "u1", "exp": 1000000000}))
        self.assertIn("NOT VERIFIED", r["WARNING"]); self.assertEqual(r["payload"]["sub"], "u1")
        self.assertTrue(r["expired_by_this_computers_clock"]); self.assertEqual(r["times_utc"]["exp"][:10], "2001-09-09")
        r = E.jwt_decode_tool("Bearer " + jwt({"alg": "none"}, {"a": 1}, ""))
        self.assertTrue(r["warnings"])
        for bad in ("abc", "a.b", "a.b.c.d.e", "!!.@@.##"):
            with self.assertRaises(ValueError):
                E.jwt_decode_tool(bad)

    def test_unicode_inspect(self):
        r = E.unicode_inspect_tool("pаypal​.com")  # Cyrillic a + zero-width space
        self.assertEqual(r["invisible"], 1); self.assertEqual(r["confusable"], 1)
        self.assertEqual(r["mixed_script_words"][0]["scripts"], ["CYRILLIC", "LATIN"])
        self.assertIn("suspicious", r["verdict"])
        self.assertTrue(any("ZERO WIDTH" in c["name"] for c in r["characters"]))
        clean = E.unicode_inspect_tool("plain text 123")
        self.assertTrue(clean["verdict"].startswith("no hidden"))
        self.assertTrue(E.unicode_inspect_tool("‮abc")["characters"][0]["flags"])

    def test_data_uri(self):
        r = E.parse_data_uri_tool("data:text/plain;charset=utf-8;base64,aGVsbG8=")
        self.assertEqual((r["media_type"], r["text"], r["base64"]), ("text/plain", "hello", True))
        self.assertEqual(r["parameters"], {"charset": "utf-8"})
        r = E.parse_data_uri_tool("data:,Hello%20World")
        self.assertEqual((r["media_type"], r["text"]), ("text/plain", "Hello World"))
        png = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00" * 8).decode()
        r = E.parse_data_uri_tool(f"data:image/gif;base64,{png}")
        self.assertEqual(r["sniffed_type"], "image/png"); self.assertIn("warning", r)
        self.assertIn("security_note", E.parse_data_uri_tool("data:image/svg+xml,<svg/>"))
        with self.assertRaises(ValueError):
            E.parse_data_uri_tool("http://x")

    def test_protocol(self):
        out = rpc("encode_decode.py", [{"method": "tools/list"}, call("encode", {"scheme": "base64", "text": "hi"}),
                                       call("decode", {"scheme": "hex", "text": "zz"}), call("jwt_decode", {"token": jwt({"alg": "HS256"}, {"x": 1})})])
        self.assertEqual(len(out[2]["result"]["tools"]), 5)
        self.assertEqual(text(out[3]), "aGk=")
        self.assertTrue(is_error(out[4]))
        self.assertEqual(data(out[5])["payload"], {"x": 1})


if __name__ == "__main__":
    unittest.main()
