import hashlib, hmac, os, re, sys, tempfile, unittest, uuid, zlib
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import id_and_hash_tools as H
from helpers import rpc, call, data, text, is_error


class IdHash(unittest.TestCase):
    def test_hash_known(self):
        self.assertEqual(H.hash_text("abc")["hex"], hashlib.sha256(b"abc").hexdigest())
        self.assertEqual(H.hash_text("abc", "sha3_256")["hex"], hashlib.sha3_256(b"abc").hexdigest())
        self.assertEqual(H.hash_text("abc", "blake2b")["bits"], 512)
        r = H.hash_text("abc", "md5")
        self.assertEqual(r["hex"], "900150983cd24fb0d6963f7d28e17f72"); self.assertIn("warning", r)
        self.assertIn("warning", H.hash_text("abc", "sha1"))
        self.assertNotIn("warning", H.hash_text("abc"))
        with self.assertRaises(ValueError):
            H.hash_text("abc", "crc99")

    def test_hmac_rfc4231(self):
        # RFC 4231 test case 2
        r = H.hmac_tool("Jefe", "what do ya want for nothing?")
        self.assertEqual(r["hex"], "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        with self.assertRaises(ValueError):
            H.hmac_tool("", "x")

    def test_compare(self):
        self.assertTrue(H.compare_digest("abc", "abc")["equal"])
        self.assertFalse(H.compare_digest("abc", "abd")["equal"])
        self.assertFalse(H.compare_digest("abc", "abcd")["equal"])
        self.assertTrue(H.compare_digest("0xAB:CD", "abcd", hex=True)["equal"])
        self.assertTrue(H.compare_digest("é", "é")["equal"])  # non-ASCII must not raise

    def test_uuid4(self):
        u = uuid.UUID(H.uuid4_tool()); self.assertEqual(u.version, 4)
        self.assertEqual(len(set(H.uuid4_tool(50))), 50)
        for bad in (0, 101):
            with self.assertRaises(ValueError):
                H.uuid4_tool(bad)

    def test_uuid7(self):
        ids = H.uuid7_tool(50, timestamp_ms=1700000000000)  # same ms for all: must still be ordered and unique
        self.assertEqual(ids, sorted(ids)); self.assertEqual(len(set(ids)), 50)
        u = uuid.UUID(ids[0])
        self.assertEqual(u.version, 7); self.assertEqual(u.variant, uuid.RFC_4122)
        self.assertEqual(u.int >> 80, 1700000000000)
        self.assertRegex(ids[0], r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        now = H.uuid7_tool(3); self.assertEqual(now, sorted(now))
        with self.assertRaises(ValueError):
            H.uuid7_tool(1, timestamp_ms=2 ** 48)

    def test_ulid(self):
        ids = H.ulid_tool(20, timestamp_ms=1700000000000)
        self.assertEqual(ids, sorted(ids)); self.assertEqual(len(set(ids)), 20)
        self.assertTrue(all(re.fullmatch(r"[0-9A-HJKMNP-TV-Z]{26}", i) for i in ids))
        # known: timestamp 0 -> 10 leading zeros
        self.assertTrue(H.ulid_tool(timestamp_ms=0).startswith("0000000000"))
        # decode timestamp back
        n = 0
        for ch in ids[0][:10]:
            n = n * 32 + H.CROCKFORD.index(ch)
        self.assertEqual(n, 1700000000000)

    def test_random_token(self):
        self.assertEqual(len(H.random_token("hex", 16)), 32)
        self.assertTrue(re.fullmatch(r"[A-Za-z0-9]{20}", H.random_token("alnum", length=20)))
        self.assertEqual(len(set(H.random_token("urlsafe", 8, count=10))), 10)
        for kw in ({"format": "nope"}, {"bytes": 0}, {"bytes": 999}, {"format": "alnum", "length": 0}):
            with self.assertRaises(ValueError):
                H.random_token(**kw)

    def test_crc32(self):
        self.assertEqual(H.crc32_tool("123456789")["hex"], "cbf43926")

    def test_hash_file(self):
        with tempfile.TemporaryDirectory() as d:
            blob = os.urandom(3 * 1024 * 1024 + 17)
            with open(os.path.join(d, "f.bin"), "wb") as f:
                f.write(blob)
            os.environ["MCP_ROOT"] = d
            try:
                r = H.hash_file("f.bin", expected=hashlib.sha256(blob).hexdigest().upper())
                self.assertEqual(r["hex"], hashlib.sha256(blob).hexdigest()); self.assertTrue(r["matches_expected"])
                self.assertEqual(r["bytes"], len(blob))
                self.assertEqual(H.hash_file("f.bin", "crc32")["hex"], f"{zlib.crc32(blob) & 0xFFFFFFFF:08x}")
                self.assertFalse(H.hash_file("f.bin", expected="00")["matches_expected"])
                for bad in ("../f.bin", "missing", "."):
                    with self.assertRaises(ValueError):
                        H.hash_file(bad)
            finally:
                del os.environ["MCP_ROOT"]

    def test_protocol(self):
        out = rpc("id_and_hash_tools.py", [{"method": "tools/list"}, call("hash", {"text": "abc"}), call("uuid7", {"count": 3}),
                                           call("hash", {"text": "x", "algorithm": "zzz"}), call("hash_file", {"path": "/etc/passwd"})],
                  env={"MCP_ROOT": tempfile.gettempdir()})
        self.assertEqual(len(out[2]["result"]["tools"]), 9)
        self.assertEqual(data(out[3])["hex"], hashlib.sha256(b"abc").hexdigest())
        self.assertEqual(len(data(out[4])), 3)
        self.assertTrue(is_error(out[5])); self.assertTrue(is_error(out[6]))


if __name__ == "__main__":
    unittest.main()
