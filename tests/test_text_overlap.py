import unittest

from compphish_impl.text_overlap import manuscript_words, shared_runs, words


class TextOverlapTests(unittest.TestCase):
    def test_finds_the_whole_shared_run(self):
        self.assertEqual(shared_runs(words("x one two three four y"), words("a one two three four b"), 3),
                         ["one two three four"])
        self.assertEqual(shared_runs(words("one two three"), words("one two three"), 3), ["one two three"])
        self.assertEqual(shared_runs(words("one two"), words("one two three"), 3), [])

    def test_split_words_and_commands_are_cleaned(self):
        self.assertEqual(words("phish-\ning \ufb01rst"), ["phishing", "first"])
        tex = r"\title{no}\begin{abstract}A \textbf{bold} claim \cite{key}.\begin{thebibliography} no"
        self.assertEqual(manuscript_words(tex), ["a", "bold", "claim"])


if __name__ == "__main__":
    unittest.main()
