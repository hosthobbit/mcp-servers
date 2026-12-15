import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pii_redact as P
from helpers import rpc, call, data, text, is_error

SAMPLE = ("Contact jane.doe@example.com or +44 7700 900123 / 020 7946 0123. NI: AB 12 34 56 C. Card 4111 1111 1111 1111. "
          "IBAN GB82 WEST 1234 5698 7654 32 please. Postcode SW1A 1AA. Server 192.168.1.10 and 2001:db8::ff00:42:8329. DOB: 04/03/1985.")


def red(t, **kw):
    return P.redact_pii(t, **kw)


class Detect(unittest.TestCase):
    def test_all_types_found(self):
        c = P.pii_report(SAMPLE)["counts"]
        for k in ("email", "phone", "ni_number", "card", "iban", "uk_postcode", "ipv4", "ipv6", "date_of_birth"):
            self.assertIn(k, c, k)
        self.assertEqual(c["phone"], 2)

    def test_luhn_and_iban_checksums_reject_bad(self):
        self.assertEqual(P.pii_report("card 4111 1111 1111 1112")["counts"], {})
        self.assertEqual(P.pii_report("iban GB82 WEST 1234 5698 7654 33")["counts"], {})
        self.assertEqual(P.pii_report("order 1234567890123456")["counts"], {})

    def test_iban_does_not_swallow_following_word(self):
        r = red("Pay GB82 WEST 1234 5698 7654 32 NOW", mode="label")
        self.assertEqual(r["redacted_text"], "Pay [IBAN_1] NOW")

    def test_ni_invalid_prefix_and_dates_need_context(self):
        self.assertEqual(P.pii_report("BG123456A and DA 12 34 56 C")["counts"].get("ni_number"), None)
        self.assertEqual(P.pii_report("Meeting on 04/03/2025")["counts"], {})
        self.assertEqual(P.pii_report("Meeting on 04/03/2025", dates="all")["counts"], {"date_of_birth": 1})
        self.assertEqual(P.pii_report("born 12 March 1985")["counts"], {"date_of_birth": 1})
        self.assertEqual(P.pii_report("DOB 31/02/1985")["counts"], {})

    def test_no_false_positives_on_plain_text(self):
        t = "Version 1.2.3.4 released at 12:30:45, total 1,234,567 items, ref A1 2BC9."
        self.assertEqual(P.pii_report(t)["counts"].get("ipv6"), None)
        self.assertEqual(P.pii_report("time 12:30:45")["counts"], {})


class Redact(unittest.TestCase):
    ORIGINALS = ["jane.doe@example.com", "7700 900123", "7946 0123", "12 34 56", "4111", "WEST", "SW1A", "192.168", "2001:db8", "04/03/1985"]

    def test_never_returns_originals_in_any_mode(self):
        for mode in ("mask", "label", "hash"):
            out = red(SAMPLE, mode=mode)["redacted_text"]
            for o in self.ORIGINALS:
                self.assertNotIn(o, out, (mode, o))

    def test_label_consistency_and_hash_stable(self):
        r = red("a@example.com b@example.com a@example.com", mode="label")["redacted_text"]
        self.assertEqual(r, "[EMAIL_1] [EMAIL_2] [EMAIL_1]")
        h = red("a@example.com x a@example.com", mode="hash")["redacted_text"].split(" x ")
        self.assertEqual(h[0], h[1]); self.assertRegex(h[0], r"\[EMAIL:[0-9a-f]{8}\]")
        self.assertNotIn("example", h[0])

    def test_mask_keeps_length_and_types_filter(self):
        r = red("mail a@example.com ip 10.0.0.1", mode="mask", types=["email"])["redacted_text"]
        self.assertEqual(r, "mail " + "*" * 13 + " ip 10.0.0.1")

    def test_bad_input(self):
        for kw in ({"mode": "x"}, {"types": ["nope"]}, {"types": []}, {"dates": "maybe"}):
            with self.assertRaises(ValueError): red("hi", **kw)
        with self.assertRaises(ValueError): red(5)
        with self.assertRaises(ValueError): red("x" * 600000)

    def test_report_has_no_values(self):
        self.assertNotIn("example", json.dumps(P.pii_report(SAMPLE)))


class Protocol(unittest.TestCase):
    def test_end_to_end(self):
        out = rpc("pii_redact.py", [call("redact_pii", {"text": SAMPLE, "mode": "label"}), call("pii_report", {"text": "nothing here"}),
                                    call("redact_pii", {"text": "x", "mode": "bad"})])
        self.assertIn("[EMAIL_1]", data(out[2])["redacted_text"])
        self.assertTrue(data(out[3])["clean"])
        self.assertTrue(is_error(out[4]))


if __name__ == "__main__":
    unittest.main()
