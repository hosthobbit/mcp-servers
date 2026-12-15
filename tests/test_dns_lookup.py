import os, socket, struct, sys, threading, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import _dns, dns_lookup
from helpers import rpc, call, data, is_error


class Packets(unittest.TestCase):
    def test_query_roundtrip(self):
        q = _dns.build_query("Example.COM.", "MX", qid=0x1234)
        p = _dns.parse_response(q)
        self.assertEqual(p["id"], 0x1234)
        self.assertEqual(p["questions"], [{"name": "example.com", "type": "MX"}])

    def test_all_record_types_roundtrip(self):
        recs = [("A", 60, "93.184.216.34"), ("AAAA", 60, "2606:2800:220:1::1"), ("MX", 300, (10, "mail.example.com")),
                ("NS", 1, "ns1.example.com"), ("CNAME", 5, "x.example.net"), ("PTR", 5, "host.example.com"),
                ("SOA", 9, ("ns.example.com", "admin.example.com", 1, 2, 3, 4, 5)), ("CAA", 9, (0, "issue", "letsencrypt.org"))]
        for t, ttl, v in recs:
            r = _dns.parse_response(_dns.build_response("example.com", t, [(t, ttl, v)]))
            a = r["answers"][0]
            self.assertEqual((a["type"], a["ttl"]), (t, ttl))
        mx = _dns.parse_response(_dns.build_response("example.com", "MX", [("MX", 1, (10, "mail.example.com"))]))
        self.assertEqual(mx["answers"][0]["data"], "10 mail.example.com")

    def test_long_txt_joined(self):
        txt = "v=DKIM1; p=" + "A" * 400
        r = _dns.parse_response(_dns.build_response("example.com", "TXT", [("TXT", 1, txt)]))
        self.assertEqual(r["answers"][0]["data"], txt)
        self.assertGreater(len(r["answers"][0]["fields"]["strings"]), 1)

    def test_malformed(self):
        for bad in (b"", b"\x00" * 5, b"\x00\x01\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c"):  # pointer loop to itself
            with self.assertRaises(_dns.DNSError):
                _dns.parse_response(bad)
        good = _dns.build_response("example.com", "A", [("A", 1, "1.2.3.4")])
        with self.assertRaises(_dns.DNSError):
            _dns.parse_response(good[:-2])

    def test_name_validation(self):
        for bad in ("", "a" * 64 + ".com", "bad name.com", "a..com", "http://x.com"):
            with self.assertRaises(_dns.DNSError):
                _dns.normalise_name(bad)
        self.assertEqual(_dns.normalise_name("Bücher.example."), "xn--bcher-kva.example")

    def test_nxdomain_rcode(self):
        r = _dns.parse_response(_dns.build_response("nope.example.com", "A", [], rcode=3))
        self.assertEqual(r["rcode"], "NXDOMAIN")

    def test_udp_and_tcp_fallback_loopback(self):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.bind(("127.0.0.1", 0)); port = udp.getsockname()[1]
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            tcp.bind(("127.0.0.1", port)); tcp.listen(1)
        except OSError:
            udp.close(); tcp.close(); self.skipTest("cannot bind matching tcp port")
        def serve():
            d, addr = udp.recvfrom(512)
            qid = struct.unpack(">H", d[:2])[0]
            udp.sendto(_dns.build_response("example.com", "A", [], qid=qid, truncated=True), addr)
            c, _ = tcp.accept(); c.recv(2)
            c.recv(512)
            full = _dns.build_response("example.com", "A", [("A", 7, "192.0.2.1")], qid=qid)
            c.sendall(struct.pack(">H", len(full)) + full); c.close()
        t = threading.Thread(target=serve, daemon=True); t.start()
        r = _dns.query("example.com", "A", "127.0.0.1", timeout=2, port=port)
        udp.close(); tcp.close()
        self.assertEqual(r["transport"], "tcp"); self.assertEqual(r["answers"][0]["data"], "192.0.2.1")


class Logic(unittest.TestCase):
    def res(self, *datas, rcode="NOERROR"):
        return {"resolver": "x", "rcode": rcode, "answers": [{"name": "e.com", "type": "A", "ttl": 1, "data": d} for d in datas]}

    def test_compare_agree_and_differ(self):
        a = dns_lookup.summarise(self.res("1.1.1.1", "2.2.2.2"), "A")
        b = dns_lookup.summarise(self.res("2.2.2.2", "1.1.1.1"), "A")
        self.assertTrue(dns_lookup.compare({"r1": a, "r2": b})["agree"])
        c = dns_lookup.summarise(self.res("3.3.3.3"), "A")
        out = dns_lookup.compare({"r1": a, "r2": c})
        self.assertFalse(out["agree"]); self.assertTrue(out["differences"])

    def test_compare_with_error_and_none(self):
        a = dns_lookup.summarise(self.res("1.1.1.1"), "A")
        out = dns_lookup.compare({"r1": a, "r2": {"error": "timeout"}})
        self.assertIn("only 1 of 2", out["summary"])
        self.assertIsNone(dns_lookup.compare({"r1": {"error": "x"}})["agree"])

    def test_nodata_note(self):
        s = dns_lookup.summarise(self.res(), "A")
        self.assertIn("NODATA", s["note"])

    def test_bad_inputs(self):
        for fn, args in ((dns_lookup.lookup, {"name": "example.com", "type": "ZZZ"}), (dns_lookup.lookup, {"name": "example.com", "resolver": "4.4.4.4"}),
                         (dns_lookup.lookup, {"name": "bad name"}), (dns_lookup.reverse_lookup, {"ip": "not-an-ip"}),
                         (dns_lookup.reverse_lookup, {"ip": "192.168.1.1"}), (dns_lookup.reverse_lookup, {"ip": "127.0.0.1"})):
            with self.assertRaises(ValueError):
                fn(**args)


class Protocol(unittest.TestCase):
    def test_end_to_end(self):
        out = rpc("dns_lookup.py", [{"method": "tools/list"}, call("lookup", {"name": "example.com", "type": "BOGUS"}),
                                    call("reverse_lookup", {"ip": "10.0.0.1"}), call("lookup", {})])
        self.assertEqual({t["name"] for t in out[2]["result"]["tools"]}, {"lookup", "compare_resolvers", "reverse_lookup"})
        self.assertTrue(is_error(out[3])); self.assertTrue(is_error(out[4])); self.assertTrue(is_error(out[5]))


if __name__ == "__main__":
    unittest.main()
