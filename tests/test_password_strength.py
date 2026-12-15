import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import password_strength as P
from helpers import rpc, call, data, text, is_error


class Score(unittest.TestCase):
    def test_common_password_is_very_weak(self):
        for pw in ("password", "Password1", "P@ssw0rd", "qwerty"):
            r = P.score_password(pw)
            self.assertEqual(r["strength"], "very weak", pw)

    def test_patterns_detected(self):
        self.assertIn("keyboard walk", P.score_password("Zj7ghjklQ")["findings"])
        self.assertIn("alphabetical/numeric sequence", P.score_password("Zj7abcdefQ")["findings"])
        self.assertIn("repeated characters", P.score_password("Zj7kkkkkQ")["findings"])
        self.assertIn("looks like a year", P.score_password("Zj7k1987Qw")["findings"])

    def test_leetspeak_only_when_a_word(self):
        self.assertTrue(any("leetspeak" in f for f in P.score_password("m0nkey-hou5e")["findings"]))
        self.assertFalse(any("leetspeak" in f for f in P.score_password("xK9#mQ2@pR4!")["findings"]))

    def test_strong_random_and_ordering(self):
        weak = P.score_password("abc12345")["entropy_bits_estimate"]
        strong = P.score_password("xK9#mQ2$vL7@pR4!zT")
        self.assertEqual(strong["strength"], "very strong")
        self.assertGreater(strong["entropy_bits_estimate"], weak)

    def test_passphrase_scored_as_words(self):
        r = P.score_password("correct-horse-battery-staple")
        self.assertLess(r["entropy_bits_estimate"], 80)
        self.assertTrue(any("passphrase" in f for f in r["findings"]))

    def test_never_echoes_password(self):
        pw = "Zq8!uniqueSecretXyz"
        import json
        self.assertNotIn(pw, json.dumps(P.score_password(pw)))

    def test_bad_input(self):
        for bad in ("", None, 5, "x" * 300):
            with self.assertRaises(ValueError): P.score_password(bad)


class Passphrase(unittest.TestCase):
    def test_word_list(self):
        self.assertGreaterEqual(len(P.WORDS), 256)
        self.assertEqual(len(P.WORDS), len(set(P.WORDS)))
        self.assertGreaterEqual(len(P.COMMON), 100)
        self.assertTrue(all(w.isalpha() and w.islower() for w in P.WORDS))

    def test_generate(self):
        r = P.generate_passphrase(6, " ", True, True)
        parts = r["passphrase"].split(" ")
        self.assertEqual(len(parts), 7); self.assertTrue(parts[0][0].isupper()); self.assertTrue(parts[-1].isdigit())
        self.assertGreater(r["entropy_bits"], 50)
        self.assertNotEqual(P.generate_passphrase()["passphrase"], P.generate_passphrase()["passphrase"])

    def test_bad_input(self):
        for kw in ({"words": 2}, {"words": 13}, {"words": "5"}, {"words": True}, {"separator": "toolong"}):
            with self.assertRaises(ValueError): P.generate_passphrase(**kw)


class Protocol(unittest.TestCase):
    def test_end_to_end(self):
        out = rpc("password_strength.py", [call("score_password", {"password": "password"}), call("generate_passphrase", {"words": 4}),
                                           call("score_password", {"password": ""}), {"method": "tools/list"}])
        self.assertEqual(data(out[2])["strength"], "very weak")
        self.assertEqual(len(data(out[3])["passphrase"].split("-")), 4)
        self.assertTrue(is_error(out[4]))
        tools = out[5]["result"]["tools"]
        self.assertIn("never paste", tools[0]["description"].lower())


if __name__ == "__main__":
    unittest.main()
