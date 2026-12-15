import gzip, os, sys, tempfile, unittest, zipfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import dmarc_report_reader as d
from helpers import rpc, call, data, is_error


def rec(ip, count, disp, dkim, spf, frm="example.com"):
    return (f"<record><row><source_ip>{ip}</source_ip><count>{count}</count><policy_evaluated><disposition>{disp}</disposition>"
            f"<dkim>{dkim}</dkim><spf>{spf}</spf></policy_evaluated></row><identifiers><header_from>{frm}</header_from></identifiers>"
            f"<auth_results><spf><domain>{frm}</domain><result>{spf}</result></spf></auth_results></record>")


def report(rid="r1", org="mail.example.org", begin=1700000000, end=1700086399, records=None):
    records = records if records is not None else [rec("192.0.2.10", 10, "none", "pass", "pass"), rec("198.51.100.7", 5, "reject", "fail", "fail"),
                                                   rec("198.51.100.7", 2, "quarantine", "fail", "fail"), rec("203.0.113.9", 4, "none", "pass", "fail")]
    return (f'<?xml version="1.0" encoding="UTF-8"?><feedback><report_metadata><org_name>{org}</org_name><email>noreply@example.org</email>'
            f"<report_id>{rid}</report_id><date_range><begin>{begin}</begin><end>{end}</end></date_range></report_metadata>"
            "<policy_published><domain>example.com</domain><adkim>r</adkim><aspf>r</aspf><p>reject</p><pct>100</pct></policy_published>"
            + "".join(records) + "</feedback>").encode()


class Base(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory(); self.out = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self.t.name)
        self.old = os.environ.get("MCP_ROOT"); os.environ["MCP_ROOT"] = self.root

    def tearDown(self):
        if self.old is None:
            os.environ.pop("MCP_ROOT", None)
        else:
            os.environ["MCP_ROOT"] = self.old
        self.t.cleanup(); self.out.cleanup()

    def w(self, name, b):
        with open(os.path.join(self.root, name), "wb") as f:
            f.write(b)
        return name


class Reports(Base):
    def test_formats(self):
        raw = report()
        self.w("a.xml", raw); self.w("b.xml.gz", gzip.compress(raw))
        with zipfile.ZipFile(os.path.join(self.root, "c.zip"), "w") as z:
            z.writestr("report.xml", raw)
        for n in ("a.xml", "b.xml.gz", "c.zip"):
            r = d.summarise_report(n)
            self.assertEqual(r["totals"]["messages"], 21, n)

    def test_summary_values(self):
        self.w("a.xml", report())
        r = d.summarise_report("a.xml")
        self.assertEqual(r["org"], "mail.example.org"); self.assertEqual(r["domain"], "example.com"); self.assertEqual(r["policy_published"]["p"], "reject")
        self.assertEqual(r["date_range_utc"], {"begin": "2023-11-14T22:13:20Z", "end": "2023-11-15T22:13:19Z"})
        t = r["totals"]
        self.assertEqual((t["dmarc_pass"], t["dmarc_fail"], t["spf_aligned_fail"], t["dkim_aligned_fail"]), (14, 7, 11, 7))
        self.assertEqual(r["dispositions"], {"none": 14, "reject": 5, "quarantine": 2})

    def test_failing_sources(self):
        self.w("a.xml", report())
        r = d.failing_sources("a.xml")
        self.assertEqual([x["source_ip"] for x in r["sources"]], ["198.51.100.7", "203.0.113.9"])
        top = r["sources"][0]
        self.assertEqual((top["messages"], top["both_fail"], top["dispositions"]), (7, 7, {"reject": 5, "quarantine": 2}))
        only = d.failing_sources("a.xml", only_dmarc_fail=True)
        self.assertEqual([x["source_ip"] for x in only["sources"]], ["198.51.100.7"])
        self.assertEqual(d.failing_sources("a.xml", limit=1)["more_not_shown"], 1)
        with self.assertRaises(ValueError):
            d.failing_sources("a.xml", limit=0)

    def test_by_disposition(self):
        self.w("a.xml", report())
        r = d.by_disposition("a.xml")["by_disposition"]
        self.assertEqual(r["reject"]["messages"], 5); self.assertEqual(r["none"]["top_sources"][0]["source_ip"], "192.0.2.10")

    def test_merge_and_dedupe(self):
        self.w("a.xml", report("r1")); self.w("a2.xml", report("r1")); self.w("b.xml", report("r2", org="other.example.net", records=[rec("198.51.100.7", 3, "reject", "fail", "fail")]))
        self.w("bad.xml", b"<nope")
        r = d.merge_reports(["a.xml", "a2.xml", "b.xml", "bad.xml"])
        self.assertEqual(r["files_read"], 2); self.assertEqual(r["duplicates_skipped"], ["a2.xml"]); self.assertEqual(len(r["unreadable"]), 1)
        self.assertEqual(r["totals"]["messages"], 24); self.assertEqual(r["failing_sources"][0]["messages"], 10)
        self.assertEqual({x["org"] for x in r["reporters"]}, {"mail.example.org", "other.example.net"})
        for bad in ([], "a.xml", ["a.xml"] * 21, [1]):
            with self.assertRaises(ValueError):
                d.merge_reports(bad)
        with self.assertRaises(ValueError):
            d.merge_reports(["bad.xml"])

    def test_output_capped(self):
        many = [rec(f"198.51.100.{i % 250 + 1}" if i < 250 else f"203.0.113.{i - 249}", 1, "none", "fail", "fail") for i in range(300)]
        self.w("m.xml", report(records=many))
        r = d.failing_sources("m.xml", limit=500)
        self.assertEqual(len(r["sources"]), 50); self.assertGreater(r["more_not_shown"], 0)

    def test_namespace_and_bad_values(self):
        raw = report(records=[rec("not-an-ip", 1, "none", "fail", "fail")]).replace(b"<feedback>", b'<feedback xmlns="http://dmarc.org/dmarc-xml/0.1">')
        self.w("ns.xml", raw)
        self.assertEqual(d.failing_sources("ns.xml")["sources"][0]["source_ip"][:8], "invalid:")


class Defence(Base):
    def test_rejects_entities_and_doctype(self):
        bomb = b'<?xml version="1.0"?><!DOCTYPE feedback [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><feedback>&b;</feedback>'
        self.w("bomb.xml", bomb)
        with self.assertRaisesRegex(ValueError, "DOCTYPE|ENTITY"):
            d.summarise_report("bomb.xml")
        self.w("dt.xml", b"<!doctype x><feedback/>")
        with self.assertRaises(ValueError):
            d.summarise_report("dt.xml")
        self.w("u16.xml", "<feedback><!DOCTYPE x></feedback>".encode("utf-16"))
        with self.assertRaises(ValueError):
            d.summarise_report("u16.xml")

    def test_size_caps(self):
        old = d.MAX_XML
        d.MAX_XML = 1000
        try:
            self.w("big.xml.gz", gzip.compress(b"<feedback>" + b"a" * 5000 + b"</feedback>"))
            with self.assertRaisesRegex(ValueError, "expands|large"):
                d.summarise_report("big.xml.gz")
            with zipfile.ZipFile(os.path.join(self.root, "big.zip"), "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("r.xml", b"<feedback>" + b"a" * 5000 + b"</feedback>")
            with self.assertRaisesRegex(ValueError, "large"):
                d.summarise_report("big.zip")
        finally:
            d.MAX_XML = old

    def test_bad_files(self):
        self.w("junk.xml", b"hello"); self.w("other.xml", b"<html/>"); self.w("empty.zip", b"PK\x03\x04junk")
        with zipfile.ZipFile(os.path.join(self.root, "noxml.zip"), "w") as z:
            z.writestr("a.txt", "x")
        for n in ("junk.xml", "other.xml", "empty.zip", "noxml.zip", "missing.xml", ""):
            with self.assertRaises(ValueError):
                d.summarise_report(n)

    def test_symlink_and_outside_refused(self):
        os.symlink(os.path.join(self.out.name, "secret.xml"), os.path.join(self.root, "link.xml"))
        with open(os.path.join(self.out.name, "secret.xml"), "wb") as f:
            f.write(report())
        for p in ("link.xml", "../x.xml", os.path.join(self.out.name, "secret.xml")):
            with self.assertRaises(ValueError):
                d.summarise_report(p)


class Protocol(Base):
    def test_end_to_end(self):
        self.w("a.xml", report()); self.w("b.xml.gz", gzip.compress(report("r9")))
        out = rpc("dmarc_report_reader.py", [call("summarise_report", {"path": "a.xml"}), call("failing_sources", {"path": "b.xml.gz"}),
                                             call("by_disposition", {"path": "a.xml"}), call("merge_reports", {"paths": ["a.xml", "b.xml.gz"]}),
                                             call("summarise_report", {"path": "../etc/passwd"})], env={"MCP_ROOT": self.root})
        self.assertEqual(data(out[2])["totals"]["messages"], 21); self.assertEqual(data(out[3])["sources"][0]["source_ip"], "198.51.100.7")
        self.assertIn("reject", data(out[4])["by_disposition"]); self.assertEqual(data(out[5])["totals"]["messages"], 42)
        self.assertTrue(is_error(out[6]))


if __name__ == "__main__":
    unittest.main()
