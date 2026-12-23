"""Inline style strings that a browser ends early, and long rel lists."""

import time
import unittest

from pyhtmlclean import Policy, sanitize

POLICY = Policy(
    elements=["p"],
    attributes={"p": ["style"]},
    allow_inline_styles=True,
    css_properties={"color", "font-family"},
)


class StyleStringTests(unittest.TestCase):
    def test_line_break_inside_a_css_string_drops_the_style(self):
        for brk in ("\n", "&#10;", "&#13;", "\r\n", "&#12;"):
            for quote in ("'", "&quot;"):
                style = "color: " + quote + "a" + brk + "; position: fixed; top: 0; " + quote
                with self.subTest(style=style):
                    self.assertEqual(sanitize('<p style="' + style + '">x</p>', POLICY), "<p>x</p>")

    def test_ordinary_styles_are_kept(self):
        self.assertEqual(
            sanitize("<p style=\"font-family: 'Open Sans', serif;\ncolor: red\">x</p>", POLICY),
            '<p style="font-family: &#x27;Open Sans&#x27;, serif; color: red">x</p>',
        )


class RelTests(unittest.TestCase):
    def test_order_duplicates_and_opener(self):
        self.assertEqual(
            sanitize('<a href="/a" target="_blank" rel="nofollow opener nofollow ugc">x</a>'),
            '<a href="/a" rel="nofollow ugc noopener noreferrer" target="_blank">x</a>',
        )

    def test_many_rel_tokens_stay_fast(self):
        rel = " ".join("t%d" % i for i in range(40000))
        start = time.process_time()
        sanitize('<a target="_blank" rel="' + rel + '">x</a>')
        self.assertLess(time.process_time() - start, 3.0)


if __name__ == "__main__":
    unittest.main()
