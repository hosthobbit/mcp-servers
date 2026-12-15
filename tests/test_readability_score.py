import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers")); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import rpc, call, data, is_error
import readability_score as r

EASY = "The cat sat on the mat. The dog ran to the park. We like to play. It is a good day. I see a red bus."
HARD = ("Notwithstanding considerable organisational complexity, the implementation of comprehensive administrative methodologies "
        "necessitates substantial interdepartmental collaboration and sophisticated infrastructural coordination.")


class T(unittest.TestCase):
    def test_syllables(self):
        for w, n in [("cat", 1), ("water", 2), ("make", 1), ("table", 2), ("jumped", 1), ("wanted", 2), ("beautiful", 3), ("organisation", 5), ("the", 1), ("boxes", 2), ("education", 4)]:
            self.assertEqual(r.syllables(w), n, w)
    def test_easy_vs_hard(self):
        e, h = r.score(EASY), r.score(HARD)
        self.assertGreater(e["flesch_reading_ease"], 90); self.assertLess(h["flesch_reading_ease"], 0)
        self.assertGreater(h["flesch_kincaid_grade"], 18); self.assertGreater(h["gunning_fog"], e["gunning_fog"])
        self.assertEqual(e["sentences"], 5); self.assertEqual(e["words"], 26)
    def test_formula_exact(self):
        s = r.score("Cat sat. Dog ran.")  # 4 words, 2 sentences, 4 syllables
        self.assertEqual(s["flesch_reading_ease"], round(206.835 - 1.015 * 2 - 84.6 * 1, 1))
        self.assertTrue(any("SMOG" in n for n in s["notes"]))
    def test_sentence_splitting_abbreviations(self):
        t = "Dr. Smith paid 3.5 pounds, e.g. for tea. He left! Did he? Yes."
        self.assertEqual(len(r.sentences(t)), 4)
    def test_long_sentences_and_passive(self):
        t = "The report was written by the team. " + "word " * 30 + "ended here. Short one."
        o = r.long_sentences(t, 25)
        self.assertEqual(o["over_threshold"], 1); self.assertGreater(o["longest"][0]["words"], 30)
        self.assertEqual(len(o["passive_voice_hints"]), 1); self.assertIn("was written", o["passive_voice_hints"][0])
        self.assertEqual(r.passive_hints(["We wrote the report."]), [])
    def test_compare(self):
        c = r.compare_texts(HARD, EASY); self.assertEqual(c["verdict"], "B is easier to read")
        self.assertEqual(r.compare_texts(EASY, EASY)["verdict"], "about the same")
    def test_reading_time(self):
        self.assertEqual(r.score(" ".join(["word"] * 476))["reading_time_minutes"], 2.0)
    def test_bad_input(self):
        for bad in ("", "   ", 5, "123 456 !!"):
            with self.assertRaises(ValueError): r.score_text(bad)
        with self.assertRaises(ValueError): r.long_sentences("Hello there.", min_words=1)
        with self.assertRaises(ValueError): r.score("a " * 200001)
    def test_protocol(self):
        out = rpc("readability_score.py", [call("score_text", {"text": EASY}), call("long_sentences", {"text": EASY}), call("compare_texts", {"text_a": EASY, "text_b": HARD}), call("score_text", {"text": ""})])
        self.assertIn("flesch_reading_ease", data(out[2])); self.assertEqual(data(out[3])["over_threshold"], 0)
        self.assertEqual(data(out[4])["verdict"], "A is easier to read"); self.assertTrue(is_error(out[5]))
if __name__ == "__main__": unittest.main()
