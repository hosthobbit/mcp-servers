import os, sys, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "servers"))
sys.path.insert(0, HERE)
import text_stats as S
from helpers import rpc, call, data, text, is_error

DOC = "Dr. Smith went to Washington. He didn't stay long! Did he like it? The U.S. trip cost 3.5 million.\n\nSecond paragraph here.\nSame paragraph.\n"


class Stats(unittest.TestCase):
    def test_counts(self):
        r = S.stats(text=DOC)
        self.assertEqual(r["paragraphs"], 2)
        self.assertEqual(r["sentences"], 6)  # Dr. and U.S. are not boundaries
        self.assertEqual(r["words"], 25)
        self.assertEqual(r["lines"], 4)
        self.assertEqual(r["characters"], len(DOC))
        self.assertGreater(r["characters"], r["characters_no_spaces"])

    def test_empty_and_unicode(self):
        r = S.stats(text="")
        self.assertEqual((r["words"], r["sentences"], r["paragraphs"]), (0, 0, 0))
        self.assertEqual(S.stats(text="Café naïve résumé — ok")["words"], 4)

    def test_reading_time_custom_and_bad(self):
        r = S.reading_time(text="word " * 300, reading_wpm=300, speaking_wpm=100)
        self.assertEqual(r["reading_time"]["seconds"], 60)
        self.assertEqual(r["speaking_time"]["seconds"], 180)
        with self.assertRaises(ValueError):
            S.reading_time(text="x", reading_wpm=0)

    def test_keyword_frequency_stopwords_density(self):
        t = "Apples and oranges. Apples are red, and the apples are sweet. Oranges are orange."
        r = S.keyword_frequency(text=t, top=2)
        self.assertEqual(r["keywords"][0], {"word": "apples", "count": 3, "density_percent": round(100 * 3 / r["total_words"], 2)})
        self.assertNotIn("and", [k["word"] for k in r["keywords"]])
        self.assertIn("and", [k["word"] for k in S.keyword_frequency(text=t, include_stopwords=True, top=5)["keywords"]])

    def test_keyword_density_phrase(self):
        r = S.keyword_density(text="Red apples are good. I like red apples. Apples!", keywords=["red apples", "APPLES", "pear"])
        self.assertEqual([x["count"] for x in r["results"]], [2, 3, 0])
        self.assertEqual(r["total_words"], 9)
        self.assertEqual(r["results"][0]["density_percent"], round(100 * 4 / 9, 2))

    def test_ngrams_and_longest(self):
        t = "machine learning is fun. machine learning is hard. deep learning is new."
        r = S.ngrams(text=t, n=2)
        self.assertEqual(r["ngrams"][0], {"phrase": "machine learning", "count": 2})
        self.assertEqual(S.ngrams(text=t, n=2, include_stopword_edges=True, top=1)["ngrams"][0]["count"], 3)
        lw = S.longest_words(text="a bb ccc machine learning", top=2)
        self.assertEqual([x["word"] for x in lw], ["learning", "machine"])

    def test_repeated_phrases_maximal(self):
        t = "we ship the best widgets in town today. we ship the best widgets in town tomorrow. unique tail words end here."
        r = S.repeated_phrases(text=t)
        self.assertEqual(r["phrases"][0]["phrase"], "we ship the best widgets in town")
        self.assertEqual(len(r["phrases"]), 1)

    def test_vocabulary_richness(self):
        r = S.vocabulary_richness(text=" ".join(f"w{i % 50}" for i in range(200)))
        self.assertEqual((r["tokens"], r["types"], r["hapax_legomena"]), (200, 50, 0))
        self.assertEqual(r["mattr_100"], 0.5)
        self.assertIsNone(S.vocabulary_richness(text="a b a")["mattr_100"])
        with self.assertRaises(ValueError):
            S.vocabulary_richness(text="... !!!")

    def test_strip_markdown_and_bad_input(self):
        md = "# Title\n\n```\ncode words here\n```\n\nSee [the docs](http://x.example/very/long/url) now.\n"
        self.assertEqual(S.stats(text=md, strip_markdown=True)["words"], 5)
        for fn, kw in ((S.stats, {}), (S.stats, {"text": "a", "path": "b"}), (S.keyword_frequency, {"text": "a", "top": 0}),
                       (S.ngrams, {"text": "a", "n": 99}), (S.keyword_density, {"text": "a", "keywords": []}),
                       (S.repeated_phrases, {"text": "a", "min_words": 5, "max_words": 3})):
            with self.assertRaises(ValueError, msg=(fn.__name__, kw)):
                fn(**kw)

    def test_protocol(self):
        out = rpc("text_stats.py", [call("stats", {"text": "One two three."}), call("ngrams", {"text": "x", "n": 99}), {"method": "tools/list"}])
        self.assertEqual(data(out[2])["words"], 3)
        self.assertTrue(is_error(out[3]))
        self.assertEqual(len(out[4]["result"]["tools"]), 8)


if __name__ == "__main__":
    unittest.main()
