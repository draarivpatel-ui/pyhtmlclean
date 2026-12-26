"""Ordinary pages must keep their links, their text and their attribute values."""

import unittest

from pyhtmlclean import POLICY_BASIC, Policy, sanitize, sanitize_url

from _support import assert_secure_and_idempotent


class LinksWithSpacesTests(unittest.TestCase):
    def test_space_in_a_link_is_encoded_not_deleted(self):
        self.assertEqual(
            sanitize('<a href="/my file.pdf">x</a>'),
            '<a href="/my%20file.pdf">x</a>',
        )
        self.assertEqual(
            sanitize('<a href="mailto:a@b.example?subject=Hello World">x</a>'),
            '<a href="mailto:a@b.example?subject=Hello%20World">x</a>',
        )

    def test_space_in_an_image_address_is_encoded(self):
        self.assertEqual(
            sanitize('<img src="/my pic.png" alt="x">', "basic"),
            '<img src="/my%20pic.png" alt="x">',
        )

    def test_spaces_around_a_link_are_trimmed(self):
        self.assertEqual(sanitize_url("  \n https://x.example/a b \t", POLICY_BASIC), "https://x.example/a%20b")

    def test_spaces_do_not_hide_a_scheme(self):
        for raw in ("java script:alert(1)", " javascript:alert(1)", "javascript :alert(1)", "d ata:text/html,x"):
            with self.subTest(raw=raw):
                self.assertIsNone(sanitize_url(raw, POLICY_BASIC))

    def test_encoded_space_is_stable(self):
        assert_secure_and_idempotent(self, '<a href="/a b?c=d e&f=g h#i j">x</a>')


class LinksThatStartLikeASchemeTests(unittest.TestCase):
    def test_relative_links_with_a_bare_ampersand_are_kept(self):
        for path in ("file.php?a=1&b=2", "data-export?x=1&y=2", "data/report?x=1&y=2", "blob.html?a&b"):
            with self.subTest(path=path):
                self.assertEqual(
                    sanitize('<a href="{0}">x</a>'.format(path)),
                    '<a href="{0}">x</a>'.format(path.replace("&", "&amp;")),
                )

    def test_references_next_to_the_scheme_name_are_still_blocked(self):
        for raw in (
            "javascript&colonalert(1)", "javascript&#x3aalert(1)", "javascript&#58;alert(1)?a&b",
            "&#106;avascript&colonalert(1)", "data&colontext/html,x&y",
        ):
            with self.subTest(raw=raw):
                self.assertIsNone(sanitize_url(raw, POLICY_BASIC))


class TextIsNotLostTests(unittest.TestCase):
    def test_zero_rowspan_reaches_the_end_of_the_row_group(self):
        for tag in ("td", "th"):
            table = (
                f'<table><tbody><tr><{tag} rowspan="0">Group</{tag}><td>A</td></tr>'
                '<tr><td>B</td></tr></tbody></table>'
            )
            self.assertEqual(sanitize(table), table)
        self.assertEqual(sanitize('<td colspan="0">A</td>'), "<td>A</td>")

    def test_frame_has_no_content_so_the_page_after_it_is_kept(self):
        self.assertEqual(sanitize('before<frame src="x">after<p>more</p>'), "beforeafter<p>more</p>")

    def test_attribute_text_follows_attribute_rules(self):
        self.assertEqual(sanitize('<p title="a&copy=2">x</p>'), '<p title="a&amp;copy=2">x</p>')
        policy = Policy(["p"], {"p": ["data-*"]})
        self.assertEqual(
            sanitize('<p data-url="/x?a=1&copy=2&reg=3">x</p>', policy),
            '<p data-url="/x?a=1&amp;copy=2&amp;reg=3">x</p>',
        )
        self.assertEqual(sanitize('<p title="&copy; 2026 &lt;b&gt;">x</p>'), '<p title="\u00a9 2026 &lt;b&gt;">x</p>')


if __name__ == "__main__":
    unittest.main()
