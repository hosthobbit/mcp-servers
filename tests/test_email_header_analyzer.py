import datetime, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import email_header_analyzer as e
from helpers import rpc, call, data, is_error

HDR = """Return-Path: <bounce@mailer.example.net>
Received: from mx.example.org (mx.example.org [198.51.100.5])
\tby inbox.example.org with ESMTPS id abc; Tue, 14 Nov 2023 10:05:30 +0000
Received: from relay.example.net (relay.example.net [203.0.113.8])
\tby mx.example.org with SMTP id def; Tue, 14 Nov 2023 10:00:10 +0000
Received: from app.example.net ([192.0.2.44])
\tby relay.example.net with ESMTP id ghi; Tue, 14 Nov 2023 10:00:08 +0000
Authentication-Results: inbox.example.org;
 spf=pass smtp.mailfrom=mailer.example.net;
 dkim=fail header.d=example.com header.s=sel1;
 dmarc=fail (p=reject) header.from=example.com
Received-SPF: pass (inbox.example.org: domain of bounce@mailer.example.net designates 203.0.113.8 as permitted sender) client-ip=203.0.113.8; envelope-from=bounce@mailer.example.net
DKIM-Signature: v=1; a=rsa-sha256; d=example.net; s=sel9; h=from:to; bh=x; b=y
From: "billing@example.com" <pay@example.org>
Reply-To: help@example.net
To: user@example.org, Second Person <second@example.org>
Subject: =?UTF-8?B?VXJnZW50?= invoice
Date: Tue, 14 Nov 2023 10:00:00 +0000

This body must be ignored: From: ignored@example.org
"""
GOOD = """Return-Path: <a@example.com>
Received: from mx.example.com (mx.example.com [192.0.2.1]) by in.example.org with ESMTPS; Tue, 14 Nov 2023 10:00:05 +0000
Authentication-Results: in.example.org; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com
From: Alice <a@example.com>
To: b@example.org
Message-ID: <1@mail.example.com>
Date: Tue, 14 Nov 2023 10:00:00 +0000
"""
NOW = datetime.datetime(2023, 11, 15, tzinfo=datetime.timezone.utc)


def sigs(r):
    return {x["signal"] for x in r["signals"]}


class Parse(unittest.TestCase):
    def test_fields(self):
        r = e.parse_headers(HDR)
        self.assertEqual(r["from"][0]["address"], "pay@example.org"); self.assertEqual(r["subject"], "Urgent invoice")
        self.assertEqual(len(r["to"]), 2); self.assertEqual(r["received_count"], 3); self.assertEqual(r["return_path"], "<bounce@mailer.example.net>")
        self.assertEqual(r["date_utc"], "2023-11-14T10:00:00Z"); self.assertIsNone(r["message_id"])

    def test_bad_input(self):
        for kw in ({}, {"headers": "just some words"}, {"headers": "a", "path": "b"}, {"headers": "From: a@example.com\n" + "X-Pad: " + "x" * 210000}):
            with self.assertRaises(ValueError):
                e.parse_headers(**kw)

    def test_crlf_and_leading_blank(self):
        self.assertEqual(e.parse_headers("\r\n" + GOOD.replace("\n", "\r\n"))["from"][0]["name"], "Alice")

    def test_recipient_cap(self):
        r = e.parse_headers("From: a@example.com\nTo: " + ", ".join(f"u{i}@example.org" for i in range(80)) + "\n")
        self.assertEqual(len(r["to"]), 50); self.assertEqual(r["more_not_shown"], {"to": 30})


class Hops(unittest.TestCase):
    def test_order_and_delays(self):
        r = e.hop_delays(HDR)
        self.assertEqual([h["by"] for h in r["hops_oldest_first"]], ["relay.example.net", "mx.example.org", "inbox.example.org"])
        self.assertEqual([h["delay_seconds"] for h in r["hops_oldest_first"]], [None, 2, 320])
        self.assertEqual(r["biggest_delay"]["hop"], 3); self.assertEqual(r["total_seconds"], 322); self.assertEqual(r["hops_oldest_first"][0]["ip"], "192.0.2.44")

    def test_negative_and_missing(self):
        h = ("Received: from a.example.com by b.example.com; Tue, 14 Nov 2023 10:00:00 +0000\nReceived: from c.example.com by a.example.com; Tue, 14 Nov 2023 11:00:00 +0000\n"
             "Received: from nodate.example.com by c.example.com\nFrom: a@example.com\n")
        r = e.hop_delays(h)
        self.assertTrue(r["warnings"]); self.assertEqual(r["unparsed_dates"], 1)
        with self.assertRaises(ValueError):
            e.hop_delays("From: a@example.com\n")


class Auth(unittest.TestCase):
    def test_verdicts(self):
        r = e.auth_results(HDR)
        self.assertEqual(r["summary"], {"spf": "pass", "dkim": "fail", "dmarc": "fail"})
        res = r["authentication_results"][0]["results"]
        self.assertEqual(res[1]["properties"]["header.d"], "example.com"); self.assertEqual(r["received_spf"][0]["client-ip"], "203.0.113.8")
        self.assertEqual(r["dkim_signatures_present"][0]["domain"], "example.net")
        self.assertIn("not verified", r["note"])

    def test_fallback_to_received_spf_and_none(self):
        r = e.auth_results("Received-SPF: softfail (x) client-ip=192.0.2.9\nFrom: a@example.com\n")
        self.assertEqual(r["summary"], {"spf": "softfail", "dkim": "not reported", "dmarc": "not reported"})


class Spoof(unittest.TestCase):
    def test_leads(self):
        r = e.spoof_signals_text(HDR, NOW)
        self.assertTrue({"display-name-address", "from-vs-return-path", "from-vs-reply-to", "missing-message-id", "dkim-fail", "dmarc-fail"} <= sigs(r))
        self.assertIn("not proof", r["note"])

    def test_clean_message(self):
        r = e.spoof_signals_text(GOOD, NOW)
        self.assertEqual(r["lead_count"], 0); self.assertEqual(r["signals"], [])

    def test_future_date_and_missing_date(self):
        r = e.spoof_signals_text(GOOD.replace("Tue, 14 Nov 2023 10:00:00 +0000\n", "Tue, 14 Nov 2033 10:00:00 +0000\n"), NOW)
        self.assertIn("date-in-future", sigs(r))
        self.assertIn("missing-date", sigs(e.spoof_signals_text(GOOD.replace("Date: Tue, 14 Nov 2023 10:00:00 +0000\n", ""), NOW)))

    def test_subdomain_is_not_a_mismatch_and_idn(self):
        h = "Return-Path: <b@mail.example.com>\nFrom: a@example.com\nMessage-ID: <1@example.com>\nDate: Tue, 14 Nov 2023 10:00:00 +0000\n"
        self.assertNotIn("from-vs-return-path", sigs(e.spoof_signals_text(h, NOW)))
        self.assertIn("idn-from-domain", sigs(e.spoof_signals_text("From: a@xn--e1afmkfd.example.com\nMessage-ID: <1@x.com>\nDate: Tue, 14 Nov 2023 10:00:00 +0000\n", NOW)))


class Files(unittest.TestCase):
    def test_eml_and_symlink(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as outside:
            with open(os.path.join(root, "m.eml"), "w") as f:
                f.write(HDR)
            with open(os.path.join(outside, "o.eml"), "w") as f:
                f.write(HDR)
            os.symlink(os.path.join(outside, "o.eml"), os.path.join(root, "l.eml"))
            old = os.environ.get("MCP_ROOT"); os.environ["MCP_ROOT"] = root
            try:
                self.assertEqual(e.parse_headers(path="m.eml")["received_count"], 3)
                for p in ("l.eml", "../o.eml", os.path.join(outside, "o.eml"), "missing.eml"):
                    with self.assertRaises(ValueError):
                        e.parse_headers(path=p)
            finally:
                if old is None:
                    os.environ.pop("MCP_ROOT")
                else:
                    os.environ["MCP_ROOT"] = old


class Protocol(unittest.TestCase):
    def test_end_to_end(self):
        out = rpc("email_header_analyzer.py", [call("parse_headers", {"headers": HDR}), call("hop_delays", {"headers": HDR}), call("auth_results", {"headers": HDR}),
                                               call("spoof_signals", {"headers": HDR}), call("parse_headers", {"headers": "nope"}), call("hop_delays", {})])
        self.assertEqual(data(out[2])["subject"], "Urgent invoice"); self.assertEqual(data(out[3])["hop_count"], 3)
        self.assertEqual(data(out[4])["summary"]["dmarc"], "fail"); self.assertIn("missing-message-id", sigs(data(out[5])))
        self.assertTrue(is_error(out[6])); self.assertTrue(is_error(out[7]))


if __name__ == "__main__":
    unittest.main()
