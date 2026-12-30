#!/usr/bin/env python3
"""Tests of zip-drafts.py's link rules, and that both specifications convert."""
import importlib.util
import os
import re
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("zip_drafts", os.path.join(HERE, "zip-drafts.py"))
zd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(zd)


class Anchors(unittest.TestCase):
    def draft(self, src):
        with tempfile.TemporaryDirectory() as d:
            return zd.draft(src, d)

    def refused(self, src):
        with self.assertRaisesRegex(SystemExit, "no heading that can be linked"):
            self.draft(src)

    def test_words_are_joined(self):
        self.assertIn("[x](#referenceimplementation)",
                      self.draft("[x](#reference-implementation)\n# Reference Implementation\n"))

    def test_one_word_stays(self):
        src = "[x](#references)\n\n## References\n"
        self.assertEqual(self.draft(src), src)

    def test_no_such_heading(self):
        self.refused("[x](#rationale)\n# References\n")

    def test_the_renderers_own_spelling_is_dead_on_github(self):
        self.refused("[x](#referenceimplementation)\n# Reference Implementation\n")

    def test_empty_anchor(self):
        self.refused("[x](#)\n# References\n")

    def test_heading_in_a_code_block(self):
        self.refused("[x](#setup)\n```\n# Setup\n```\n")

    def test_heading_with_punctuation(self):
        self.refused("[x](#5-session)\n## 5. Session\n")


class Specifications(unittest.TestCase):
    def test_both_convert(self):
        for name in zd.DRAFTS:
            with open(os.path.join(zd.ROOT, "docs", name), encoding="utf-8") as f:
                src = f.read()
            with tempfile.TemporaryDirectory() as d:
                for zip_name in zd.ZIP_LINK.findall(src):
                    open(os.path.join(d, zip_name + ".md"), "w").close()
                out = zd.draft(src, d)
            self.assertNotRegex(out, r"\]\(#[a-z0-9]*-", name)
            self.assertEqual(len(re.findall(r"\]\(#", src)), len(re.findall(r"\]\(#", out)), name)


if __name__ == "__main__":
    unittest.main()
