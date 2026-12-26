"""URL scheme, obfuscation and srcset hardening tests."""

import unittest

from pyhtmlclean import POLICY_BASIC, Policy, sanitize, sanitize_srcset, sanitize_url, tokenize

DANGEROUS_URLS = [
    "javascript:alert(1)",
    "JaVaScRiPt:alert(1)",
    "vbscript:msgbox(1)",
    "data:text/html,<script>alert(1)</script>",
    "data:image/svg+xml;base64,PHN2Zz4=",
    "blob:https://example.invalid/uuid",
    "file:///etc/passwd",
    "ftp://example.invalid/x",
    "jav&#x61;script:alert(1)",
    "java&#115;cript:alert(1)",
    "&#106;avascript:alert(1)",
    "&#0000106;avascript:alert(1)",
    "&#x6a;avascript:alert(1)",
    "javascript&colon;alert(1)",
    "javascript&#58;alert(1)",
    "javascript&#x3a;alert(1)",
    "java&Tab;script:alert(1)",
    "&Tab;javascript:alert(1)",
    "java&NewLine;script:alert(1)",
    "java\tscript:alert(1)",
    "java\nscript:alert(1)",
    "java\rscript:alert(1)",
    "java\x00script:alert(1)",
    "\x01javascript:alert(1)",
    "jav&#x09;ascript:alert(1)",
    "java&#x0A;script:alert(1)",
    "java&#13;script:alert(1)",
    "&#x6a;ava&#x09;script:alert(1)",
    " javascript:alert(1)",
    "\tjavascript:alert(1)",
    "\njavascript:alert(1)",
    "java\u2028script:alert(1)",
    "jav&#x09;ascript&colon;alert(1)",
    "&#x09;java&#x0a;script:alert(1)",
    "&#106&#97&#118&#97script:alert(1)",
    "&#x6a&#x61&#x76&#x61&#x73&#x63&#x72&#x69&#x70&#x74&#x3aalert(1)",
    "&amp;#106;avascript:alert(1)",
    "javascript\\:alert(1)",
    "/\\evil.invalid",
    "C:\\Windows\\x",
    "//evil.invalid/x",
]

SAFE_URLS = [
    "https://example.invalid/x",
    "http://example.invalid/x",
    "mailto:user@example.invalid",
    "tel:+15551234567",
    "/path",
    "./path",
    "../path",
    "#section",
    "path/page.html",
    "?q=1",
    "",
    "#",
]


class DangerousURLTests(unittest.TestCase):
    pass


def _make_dangerous_url_test(url):
    def test(self):
        source = '<a href="{0}">x</a>'.format(url)
        self.assertEqual(sanitize(source, "strict"), "<a>x</a>", url)
        self.assertEqual(sanitize(sanitize(source, "strict"), "strict"), "<a>x</a>")
    return test


for _index, _url in enumerate(DANGEROUS_URLS, 1):
    setattr(
        DangerousURLTests,
        "test_dangerous_url_{0:03d}".format(_index),
        _make_dangerous_url_test(_url),
    )


class SafeURLTests(unittest.TestCase):
    pass


def _make_safe_url_test(url):
    def test(self):
        source = '<a href="{0}">x</a>'.format(url)
        expected = '<a href="{0}">x</a>'.format(url)
        self.assertEqual(sanitize(source, "strict"), expected, url)
    return test


for _index, _url in enumerate(SAFE_URLS, 1):
    setattr(
        SafeURLTests,
        "test_safe_url_{0:03d}".format(_index),
        _make_safe_url_test(_url),
    )


def _output_attribute_values(output, attribute):
    values = []
    for token in tokenize(output):
        if token.type != "start":
            continue
        for name, value in token.attributes:
            if name == attribute:
                values.append("" if value is None else value)
    return values


def assert_no_raw_nul_split_destination(case, source, attribute):
    policy = Policy(["a"], {"a": ["href", attribute]})
    output = sanitize(source, policy)
    for value in _output_attribute_values(output, attribute):
        case.assertNotIn("https://evil.example", value.split(), (attribute, output))


class URLPolicyTests(unittest.TestCase):
    def test_custom_schemes_cannot_allowlist_blocked_schemes(self):
        for scheme in ("javascript", "vbscript", "data", "file", "blob"):
            with self.subTest(scheme=scheme):
                policy = Policy(["a"], {"a": ["href"]}, schemes=[scheme])
                self.assertEqual(sanitize('<a href="{0}:x">x</a>'.format(scheme), policy), "<a>x</a>")

    def test_allowed_schemes_can_be_changed(self):
        policy = Policy(["a"], {"a": ["href"]}, schemes=["https", "ftp"])
        self.assertEqual(
            sanitize('<a href="ftp://example.invalid/x">x</a>', policy),
            '<a href="ftp://example.invalid/x">x</a>',
        )
        self.assertEqual(sanitize('<a href="http://example.invalid/x">x</a>', policy), "<a>x</a>")

    def test_protocol_relative_opt_in(self):
        policy = Policy(["a"], {"a": ["href"]}, allow_protocol_relative=True)
        self.assertEqual(
            sanitize('<a href="//example.invalid/x">x</a>', policy),
            '<a href="https://example.invalid/x">x</a>',
        )

    def test_protocol_relative_blocked_by_default(self):
        self.assertEqual(sanitize('<a href="//example.invalid/x">x</a>', "strict"), "<a>x</a>")

    def test_relative_urls_can_be_disabled(self):
        policy = Policy(["a"], {"a": ["href"]}, allow_relative_urls=False)
        self.assertEqual(sanitize('<a href="/x">x</a>', policy), "<a>x</a>")
        self.assertEqual(
            sanitize('<a href="https://example.invalid/x">x</a>', policy),
            '<a href="https://example.invalid/x">x</a>',
        )

    def test_empty_and_fragment_urls_survive_relative_opt_out(self):
        policy = Policy(["a"], {"a": ["href"]}, allow_relative_urls=False)
        self.assertEqual(sanitize('<a href="">x</a>', policy), '<a href="">x</a>')
        self.assertEqual(sanitize('<a href="#">x</a>', policy), '<a href="#">x</a>')

    def test_colon_after_path_is_relative(self):
        self.assertEqual(
            sanitize('<a href="/path/javascript:alert(1)">x</a>', "strict"),
            '<a href="/path/javascript:alert(1)">x</a>',
        )

    def test_invalid_scheme_like_prefix_is_blocked(self):
        self.assertIsNone(sanitize_url("1javascript:alert(1)", POLICY_BASIC))

    def test_nested_entity_decoding_is_conservative(self):
        self.assertIsNone(sanitize_url("&amp;#106;avascript:alert(1)", POLICY_BASIC))

    def test_unicode_whitespace_inside_scheme_is_removed(self):
        self.assertIsNone(sanitize_url("java\u2028script:alert(1)", POLICY_BASIC))

    def test_url_attributes_cover_required_names(self):
        attrs = ["href", "src", "action", "poster", "cite", "background"]
        policy = Policy(["x"], {"x": attrs})
        for attr in attrs:
            with self.subTest(attr=attr):
                bad = '<x {0}="javascript:alert(1)">x</x>'.format(attr)
                good = '<x {0}="https://example.invalid/x">x</x>'.format(attr)
                self.assertEqual(sanitize(bad, policy), "<x>x</x>")
                self.assertEqual(
                    sanitize(good, policy),
                    '<x {0}="https://example.invalid/x">x</x>'.format(attr),
                )

    def test_lesser_used_url_attributes_are_scheme_validated(self):
        attrs = [
            "formaction", "longdesc", "xlink:href", "ping", "data",
            "codebase", "usemap", "dynsrc", "lowsrc",
        ]
        policy = Policy(["x"], {"x": attrs})
        for attr in attrs:
            with self.subTest(attr=attr):
                bad = '<x {0}="javascript:alert(1)">x</x>'.format(attr)
                good = '<x {0}="https://example.invalid/x">x</x>'.format(attr)
                self.assertEqual(sanitize(bad, policy), "<x>x</x>")
                self.assertEqual(
                    sanitize(good, policy),
                    '<x {0}="https://example.invalid/x">x</x>'.format(attr),
                )

    def test_custom_longdesc_and_formaction_are_url_aware(self):
        policy = Policy(
            ["img", "button"],
            {"img": ["src", "longdesc"], "button": ["formaction"]},
        )
        self.assertEqual(
            sanitize('<img src="x" longdesc="javascript:alert(1)">', policy),
            '<img src="x">',
        )
        self.assertEqual(
            sanitize('<button formaction="javascript:alert(1)">go</button>', policy),
            '<button>go</button>',
        )
        self.assertEqual(
            sanitize('<img src="x" longdesc="https://example.invalid/description">', policy),
            '<img src="x" longdesc="https://example.invalid/description">',
        )
        self.assertEqual(
            sanitize('<button formaction="https://example.invalid/submit">go</button>', policy),
            '<button formaction="https://example.invalid/submit">go</button>',
        )

    def test_ping_raw_nul_decimal_reference_cannot_create_destination(self):
        source = '<a href="/x" ping="https://a.example&#\x0032;https://evil.example">x</a>'
        assert_no_raw_nul_split_destination(self, source, "ping")

    def test_ping_raw_nul_hex_reference_cannot_create_destination(self):
        source = '<a href="/x" ping="https://a.example&\x00#x20;https://evil.example">x</a>'
        assert_no_raw_nul_split_destination(self, source, "ping")

    def test_attributionsrc_raw_nul_decimal_reference_cannot_create_destination(self):
        source = '<a href="/x" attributionsrc="https://a.example&#\x0032;https://evil.example">x</a>'
        assert_no_raw_nul_split_destination(self, source, "attributionsrc")

    def test_attributionsrc_raw_nul_hex_reference_cannot_create_destination(self):
        source = '<a href="/x" attributionsrc="https://a.example&\x00#x20;https://evil.example">x</a>'
        assert_no_raw_nul_split_destination(self, source, "attributionsrc")

    def test_ping_validates_every_url_in_list(self):
        policy = Policy(["a"], {"a": ["href", "ping"]})
        self.assertEqual(
            sanitize('<a href="/x" ping="/one /two">x</a>', policy),
            '<a href="/x" ping="/one /two">x</a>',
        )
        self.assertEqual(
            sanitize('<a href="/x" ping="/one javascript:alert(1)">x</a>', policy),
            '<a href="/x">x</a>',
        )

    def test_ping_unicode_whitespace_does_not_split_destinations(self):
        policy = Policy(["a"], {"a": ["href", "ping"]})
        for whitespace in ("\u00a0", "\u2028", "\x0b"):
            with self.subTest(whitespace=whitespace):
                source = '<a href="/x" ping="/one{0}/two">x</a>'.format(whitespace)
                self.assertEqual(
                    sanitize(source, policy),
                    '<a href="/x" ping="/one/two">x</a>',
                )

    def test_url_list_whitespace_only_tokens_are_rejected(self):
        for attribute in ("ping", "attributionsrc"):
            policy = Policy(["a"], {"a": ["href", attribute]})
            for whitespace in ("\u00a0", "\u2003"):
                with self.subTest(attribute=attribute, whitespace=whitespace):
                    source = '<a href="/x" {0}="{1}">x</a>'.format(attribute, whitespace)
                    output = sanitize(source, policy)
                    self.assertEqual(output, '<a href="/x">x</a>')
                    self.assertEqual(sanitize(output, policy), output)

    def test_ping_nested_encoded_ascii_whitespace_cannot_create_destinations(self):
        policy = Policy(["a"], {"a": ["href", "ping"]})
        for reference in ("&amp;#32;", "&amp;#x09;", "&amp;#x0A;", "&amp;#13;", "&amp;#x0C;"):
            with self.subTest(reference=reference):
                source = '<a href="/x" ping="/one{0}/two">x</a>'.format(reference)
                self.assertEqual(
                    sanitize(source, policy),
                    '<a href="/x" ping="/one/two">x</a>',
                )

    def test_ping_single_decoded_ascii_whitespace_still_splits(self):
        policy = Policy(["a"], {"a": ["href", "ping"]})
        self.assertEqual(
            sanitize('<a href="/x" ping="/one&#32;/two">x</a>', policy),
            '<a href="/x" ping="/one /two">x</a>',
        )

    def test_attributionsrc_nested_encoded_ascii_whitespace_cannot_create_destinations(self):
        policy = Policy(["a"], {"a": ["href", "attributionsrc"]})
        self.assertEqual(
            sanitize(
                '<a href="/x" attributionsrc="https://a.invalid/source&amp;#32;path">x</a>',
                policy,
            ),
            '<a href="/x" attributionsrc="https://a.invalid/sourcepath">x</a>',
        )

    def test_ping_nested_encoded_dangerous_scheme_is_still_blocked(self):
        policy = Policy(["a"], {"a": ["href", "ping"]})
        self.assertEqual(
            sanitize('<a href="/x" ping="/safe &amp;#106;avascript:alert(1)">x</a>', policy),
            '<a href="/x">x</a>',
        )

    def test_attributionsrc_is_url_validated_under_wildcard_policy(self):
        policy = Policy(["a"], {"a": ["*"]})
        self.assertEqual(
            sanitize('<a href="/x" attributionsrc="javascript:alert(1)">x</a>', policy),
            '<a href="/x">x</a>',
        )

    def test_attributionsrc_validates_every_url_in_list(self):
        policy = Policy(["a"], {"a": ["href", "attributionsrc"]})
        self.assertEqual(
            sanitize(
                '<a href="/x" attributionsrc="https://a.invalid/source https://b.invalid/source">x</a>',
                policy,
            ),
            '<a href="/x" attributionsrc="https://a.invalid/source https://b.invalid/source">x</a>',
        )
        self.assertEqual(
            sanitize(
                '<a href="/x" attributionsrc="https://a.invalid/source javascript:alert(1)">x</a>',
                policy,
            ),
            '<a href="/x">x</a>',
        )

    def test_empty_attributionsrc_is_preserved(self):
        policy = Policy(["a"], {"a": ["href", "attributionsrc"]})
        for source in (
            '<a href="/x" attributionsrc>x</a>',
            '<a href="/x" attributionsrc="">x</a>',
        ):
            with self.subTest(source=source):
                self.assertEqual(
                    sanitize(source, policy),
                    '<a href="/x" attributionsrc="">x</a>',
                )

    def test_ping_reassembled_reference_token_is_rejected_and_idempotent(self):
        policy = Policy(["a"], {"a": ["href", "ping"]}, allow_relative_urls=True)
        source = '<a href="/x" ping="&\u00a0#32;">x</a>'
        once = sanitize(source, policy)
        twice = sanitize(once, policy)
        self.assertEqual(once, '<a href="/x">x</a>')
        self.assertEqual(twice, once)

    def test_attributionsrc_reassembled_reference_token_is_rejected_and_idempotent(self):
        policy = Policy(["a"], {"a": ["href", "attributionsrc"]}, allow_relative_urls=True)
        source = '<a href="/x" attributionsrc="&\u00a0#32;">x</a>'
        once = sanitize(source, policy)
        twice = sanitize(once, policy)
        self.assertEqual(once, '<a href="/x">x</a>')
        self.assertEqual(twice, once)

    def test_single_url_reassembled_reference_is_rejected_and_idempotent(self):
        policy = Policy(["a"], {"a": ["href"]}, allow_relative_urls=True)
        source = '<a href="&\u00a0#32;">x</a>'
        once = sanitize(source, policy)
        twice = sanitize(once, policy)
        self.assertEqual(once, "<a>x</a>")
        self.assertEqual(twice, once)

    def test_single_url_apostrophe_is_stable_across_serialization(self):
        source = '<a href="data/user\'s-guide">x</a>'
        once = sanitize(source, "prose")
        twice = sanitize(once, "prose")
        self.assertEqual(once, '<a href="data/user&#x27;s-guide">x</a>')
        self.assertEqual(twice, once)

    def test_serializer_escape_does_not_hide_reference_reassembly(self):
        policy = Policy(["a"], {"a": ["href"]}, allow_relative_urls=True)
        source = '<a href="data/user\'s&\u00a0#32;">x</a>'
        once = sanitize(source, policy)
        twice = sanitize(once, policy)
        self.assertEqual(once, "<a>x</a>")
        self.assertEqual(twice, once)

    def test_empty_formaction_is_rejected_when_relative_urls_are_disabled(self):
        policy = Policy(
            ["form", "button"],
            {"form": ["action"], "button": ["formaction"]},
            allow_relative_urls=False,
        )
        source = '<form action="https://example.invalid/ok"><button formaction="">go</button></form>'
        output = sanitize(source, policy)
        self.assertEqual(
            output,
            '<form action="https://example.invalid/ok"><button>go</button></form>',
        )
        self.assertEqual(sanitize(output, policy), output)

    def test_empty_formaction_is_allowed_when_relative_urls_are_enabled(self):
        policy = Policy(
            ["form", "button"],
            {"form": ["action"], "button": ["formaction"]},
            allow_relative_urls=True,
        )
        source = '<form action="https://example.invalid/ok"><button formaction="">go</button></form>'
        output = sanitize(source, policy)
        self.assertEqual(output, source)
        self.assertEqual(sanitize(output, policy), output)

    def test_url_list_bare_fragment_is_not_a_placeholder_when_relative_urls_are_disabled(self):
        for attribute in ("ping", "attributionsrc"):
            with self.subTest(attribute=attribute):
                policy = Policy(["a"], {"a": ["href", attribute]}, allow_relative_urls=False)
                source = '<a href="#" {0}="#">x</a>'.format(attribute)
                output = sanitize(source, policy)
                self.assertEqual(output, '<a href="#">x</a>')
                self.assertEqual(sanitize(output, policy), output)

    def test_area_href_fragment_placeholder_survives_relative_opt_out(self):
        policy = Policy(["area"], {"area": ["href"]}, allow_relative_urls=False)
        output = sanitize('<area href="#">', policy)
        self.assertEqual(output, '<area href="#">')
        self.assertEqual(sanitize(output, policy), output)

    def test_url_list_vertical_tab_reference_is_a_nonempty_invalid_token(self):
        for attribute in ("ping", "attributionsrc"):
            with self.subTest(attribute=attribute):
                policy = Policy(["a"], {"a": ["href", attribute]})
                source = '<a href="/x" {0}="&#x0b;">x</a>'.format(attribute)
                output = sanitize(source, policy)
                self.assertEqual(output, '<a href="/x">x</a>')
                self.assertEqual(sanitize(output, policy), output)

    def test_url_list_legacy_semicolonless_query_entities_are_preserved(self):
        value = "https://a.invalid/?x=1&copy=1 https://b.invalid/?y=2&copy=1"
        escaped = "https://a.invalid/?x=1&amp;copy=1 https://b.invalid/?y=2&amp;copy=1"
        for attribute in ("ping", "attributionsrc"):
            with self.subTest(attribute=attribute):
                policy = Policy(["a"], {"a": ["href", attribute]})
                source = '<a href="/x" {0}="{1}">x</a>'.format(attribute, value)
                output = sanitize(source, policy)
                self.assertEqual(
                    output,
                    '<a href="/x" {0}="{1}">x</a>'.format(attribute, escaped),
                )
                self.assertEqual(sanitize(output, policy), output)

    def test_protocol_relative_rewrite_respects_scheme_allowlist_everywhere(self):
        policy = Policy(
            ["a", "img"],
            {"a": ["href", "ping"], "img": ["srcset"]},
            schemes=["http"],
            allow_protocol_relative=True,
            allow_relative_urls=False,
        )
        self.assertEqual(sanitize('<a href="//example.invalid/x">x</a>', policy), "<a>x</a>")
        self.assertIsNone(sanitize_srcset("//example.invalid/x.png 1x", policy))
        self.assertEqual(
            sanitize('<a href="http://example.invalid/x" ping="//example.invalid/x">x</a>', policy),
            '<a href="http://example.invalid/x">x</a>',
        )
        https_policy = policy.replace(schemes=["http", "https"])
        self.assertEqual(
            sanitize('<a href="//example.invalid/x">x</a>', https_policy),
            '<a href="https://example.invalid/x">x</a>',
        )

    def test_target_values_are_limited(self):
        self.assertEqual(
            sanitize('<a href="/x" target="_blank">x</a>', "strict"),
            '<a href="/x" rel="noopener noreferrer" target="_blank">x</a>',
        )
        self.assertEqual(sanitize('<a href="/x" target="evil">x</a>', "strict"), '<a href="/x">x</a>')

    def test_rel_noopener_merges_existing_tokens(self):
        self.assertEqual(
            sanitize('<a href="/x" target="_blank" rel="ugc">x</a>', "strict"),
            '<a href="/x" rel="ugc noopener noreferrer" target="_blank">x</a>',
        )

    def test_rel_noopener_can_be_disabled_explicitly(self):
        policy = Policy(["a"], {"a": ["href", "target"]}, rel_noopener=False)
        self.assertEqual(
            sanitize('<a href="/x" target="_blank">x</a>', policy),
            '<a href="/x" target="_blank">x</a>',
        )

    def test_rel_stylesheet_and_import_are_removed(self):
        self.assertEqual(
            sanitize('<a href="/x" rel="stylesheet">x</a>', "strict"),
            '<a href="/x">x</a>',
        )
        self.assertEqual(
            sanitize('<a href="/x" rel="import">x</a>', "strict"),
            '<a href="/x">x</a>',
        )

    def test_rel_opener_is_removed_when_blank_target_is_forced(self):
        self.assertEqual(
            sanitize('<a href="/x" target="_blank" rel="opener ugc">x</a>', "strict"),
            '<a href="/x" rel="ugc noopener noreferrer" target="_blank">x</a>',
        )

    def test_srcset_zero_width_is_rejected(self):
        self.assertIsNone(sanitize_srcset("/x.png 0w", POLICY_BASIC))

    def test_srcset_long_width_digits_do_not_use_bignum_conversion(self):
        digits = "9" * 10000
        value = "/x.png " + digits + "w"
        self.assertEqual(sanitize_srcset(value, POLICY_BASIC), value)


class SrcsetTests(unittest.TestCase):
    def test_safe_density_srcset_is_preserved(self):
        self.assertEqual(
            sanitize(
                '<img src="/a.png" srcset="/a.png 1x, /a@2x.png 2x">',
                "basic",
            ),
            '<img src="/a.png" srcset="/a.png 1x, /a@2x.png 2x">',
        )

    def test_safe_width_srcset_is_preserved(self):
        self.assertEqual(
            sanitize('<img srcset="/small.png 480w, /large.png 1024w">', "basic"),
            '<img srcset="/small.png 480w, /large.png 1024w">',
        )

    def test_javascript_srcset_candidate_drops_whole_attribute(self):
        self.assertEqual(
            sanitize('<img srcset="/ok.png 1x, javascript:alert(1) 2x">', "basic"),
            "<img>",
        )

    def test_data_srcset_candidate_drops_whole_attribute(self):
        self.assertEqual(
            sanitize('<img srcset="data:image/svg+xml;base64,AAAA 1x">', "basic"),
            "<img>",
        )

    def test_entity_obfuscated_srcset_is_blocked(self):
        self.assertEqual(
            sanitize('<img srcset="&#106;avascript:alert(1) 1x">', "basic"),
            "<img>",
        )

    def test_unknown_srcset_descriptor_is_rejected(self):
        self.assertIsNone(sanitize_srcset("/x.png 1q", POLICY_BASIC))

    def test_duplicate_srcset_descriptors_are_rejected(self):
        self.assertIsNone(sanitize_srcset("/x.png 1x 2x", POLICY_BASIC))

    def test_mixed_width_and_density_are_rejected(self):
        self.assertIsNone(sanitize_srcset("/x.png 100w 2x", POLICY_BASIC))

    def test_empty_srcset_is_rejected(self):
        self.assertIsNone(sanitize_srcset("", POLICY_BASIC))

    def test_srcset_without_descriptor_is_valid(self):
        self.assertEqual(sanitize_srcset("/x.png", POLICY_BASIC), "/x.png")

    def test_srcset_decimal_density_is_valid(self):
        self.assertEqual(sanitize_srcset("/x.png 1.5x", POLICY_BASIC), "/x.png 1.5x")

    def test_srcset_height_descriptor_requires_width(self):
        self.assertIsNone(sanitize_srcset("/x.png 100h", POLICY_BASIC))
        self.assertEqual(sanitize_srcset("/x.png 100w 100h", POLICY_BASIC), "/x.png 100w 100h")

    def test_srcset_commas_inside_urls_are_preserved(self):
        value = "https://cdn.example.invalid/w_400,h_300,c_fill/sample.jpg 400w"
        self.assertEqual(sanitize_srcset(value, POLICY_BASIC), value)

    def test_srcset_comma_url_without_descriptor_is_not_split(self):
        self.assertEqual(sanitize_srcset("/comma,inside.png", POLICY_BASIC), "/comma,inside.png")

    def test_srcset_dangerous_candidate_after_comma_url_drops_attribute(self):
        value = "/safe,optimized.png 1x, javascript:alert(1) 2x"
        self.assertIsNone(sanitize_srcset(value, POLICY_BASIC))

    def test_srcset_zero_density_is_rejected(self):
        self.assertIsNone(sanitize_srcset("/x.png 0x", POLICY_BASIC))

    def test_srcset_protocol_relative_respects_policy(self):
        self.assertIsNone(sanitize_srcset("//example.invalid/x.png 1x", POLICY_BASIC))
        policy = POLICY_BASIC.replace(allow_protocol_relative=True)
        self.assertEqual(
            sanitize_srcset("//example.invalid/x.png 1x", policy),
            "https://example.invalid/x.png 1x",
        )

    def test_srcset_non_ascii_whitespace_only_candidate_is_rejected(self):
        for value in ("\u00a0", "\u00a0 1x", "\u00a0, /x.png 1x"):
            with self.subTest(value=value):
                self.assertIsNone(sanitize_srcset(value, POLICY_BASIC))

    def test_srcset_descriptor_cannot_be_promoted_after_url_cleanup(self):
        output = sanitize('<img srcset="\u00a0 1x">', "basic")
        self.assertEqual(output, "<img>")
        self.assertEqual(sanitize(output, "basic"), output)

    def test_srcset_trailing_commas_are_rejected(self):
        for value in ("/x.png,", "/x.png, ", "/x.png 1x,", "/x.png 1x, "):
            with self.subTest(value=value):
                self.assertIsNone(sanitize_srcset(value, POLICY_BASIC))

    def test_srcset_boundaries_use_one_attribute_decode(self):
        self.assertEqual(sanitize_srcset("/x&amp;#32;1x", POLICY_BASIC), "/x1x")
        self.assertEqual(sanitize_srcset("/x&#32;1x", POLICY_BASIC), "/x 1x")

    def test_srcset_canonical_trailing_comma_breaks_fixed_point(self):
        self.assertIsNone(sanitize_srcset("/x,\u00a0 1x", POLICY_BASIC))

    def test_srcset_serialized_urls_are_idempotent_under_presets(self):
        values = (
            "data/a.png?x=1&amp;amp;y=2 1x",
            "data/user's-image.png 1x",
            "data/a.png?x=1&amp;y=2 1x",
        )
        for policy in ("basic", "prose"):
            for value in values:
                with self.subTest(policy=policy, value=value):
                    html = '<img srcset="{0}">'.format(value)
                    once = sanitize(html, policy)
                    self.assertEqual(sanitize(once, policy), once)
