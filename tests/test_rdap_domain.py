import os, sys, unittest
from datetime import datetime, timezone
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import rdap_domain as r
from helpers import rpc, call, data, is_error

NOW = datetime(2026, 3, 1, tzinfo=timezone.utc)
DOMAIN = {"ldhName": "EXAMPLE.COM", "status": ["client delete prohibited", "client transfer prohibited"],
          "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"}, {"eventAction": "expiration", "eventDate": "2026-03-15T04:00:00Z"},
                     {"eventAction": "last changed", "eventDate": "2026-01-01T00:00:00Z"}],
          "nameservers": [{"ldhName": "B.IANA-SERVERS.NET"}, {"ldhName": "A.IANA-SERVERS.NET"}], "secureDNS": {"delegationSigned": True},
          "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar, Inc."]]],
                        "publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}], "entities": [{"roles": ["abuse"]}]},
                       {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "REDACTED PERSON"]]]}]}
IP = {"name": "NET-EXAMPLE", "handle": "NET-192-0-2-0-1", "startAddress": "192.0.2.0", "endAddress": "192.0.2.255", "ipVersion": "v4", "type": "ALLOCATION", "country": "US",
      "cidr0_cidrs": [{"v4prefix": "192.0.2.0", "length": 24}], "events": [{"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"}],
      "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Networks"]]]},
                   {"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@example.net"]]]}]}
ASN = {"name": "EXAMPLE-AS", "handle": "AS64500", "startAutnum": 64500, "endAutnum": 64500, "country": "US",
       "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Networks"]]]}]}


class Parse(unittest.TestCase):
    def test_domain(self):
        d = r.parse_domain(DOMAIN, NOW)
        self.assertEqual(d["domain"], "example.com"); self.assertEqual(d["registrar"], "Example Registrar, Inc."); self.assertEqual(d["registrar_iana_id"], "376")
        self.assertEqual(d["days_to_expiry"], 14); self.assertTrue(any("expires in 14" in w for w in d["warnings"]))
        self.assertEqual(d["nameservers"], ["a.iana-servers.net", "b.iana-servers.net"]); self.assertTrue(d["dnssec_signed"])
        self.assertNotIn("REDACTED PERSON", str(d))

    def test_expired_and_hold(self):
        j = dict(DOMAIN, status=["client hold"], events=[{"eventAction": "expiration", "eventDate": "2026-02-01T00:00:00Z"}])
        w = " ".join(r.parse_domain(j, NOW)["warnings"])
        self.assertIn("expired 28", w); self.assertIn("client hold", w)

    def test_sparse_domain(self):
        d = r.parse_domain({"ldhName": "x.test"}, NOW)
        self.assertIsNone(d["days_to_expiry"]); self.assertIn("no nameservers listed", d["warnings"])

    def test_ip(self):
        i = r.parse_ip(IP)
        self.assertEqual(i["cidrs"], ["192.0.2.0/24"]); self.assertEqual(i["abuse_contacts"], ["abuse@example.net"]); self.assertEqual(i["owner"], "Example Networks")

    def test_asn(self):
        a = r.parse_asn(ASN)
        self.assertEqual(a["range"], "AS64500"); self.assertEqual(a["owner"], "Example Networks")


class Inputs(unittest.TestCase):
    def test_bad_inputs(self):
        for fn, args in ((r.domain, {"name": ""}), (r.domain, {"name": "localhost"}), (r.domain, {"name": "bad name.com"}), (r.domain, {"name": "192.0.2.1"}),
                         (r.ip_lookup, {"ip": "nope"}), (r.ip_lookup, {"ip": "10.1.2.3"}), (r.ip_lookup, {"ip": "::1"}),
                         (r.asn, {"asn": "AS-1"}), (r.asn, {"asn": 99999999999}), (r.asn, {"asn": "abc"})):
            with self.assertRaises(ValueError, msg=str(args)):
                fn(**args)


class Protocol(unittest.TestCase):
    def test_end_to_end(self):
        out = rpc("rdap_domain.py", [{"method": "tools/list"}, call("ip_lookup", {"ip": "192.168.0.1"}), call("asn", {"asn": "x"}), call("domain", {})])
        self.assertEqual({t["name"] for t in out[2]["result"]["tools"]}, {"domain", "ip_lookup", "asn"})
        self.assertTrue(is_error(out[3])); self.assertTrue(is_error(out[4])); self.assertTrue(is_error(out[5]))


if __name__ == "__main__":
    unittest.main()
