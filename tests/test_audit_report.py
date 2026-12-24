"""Tests for the typed audit report and its match with inspect_html."""

from __future__ import annotations

import dataclasses
import json
import typing
import unittest

from pyhtmlclean import AuditReport, HtmlCleanError, Sanitizer, audit_html, inspect_html

INT_FIELDS = {
    "input_length", "output_length", "tokens", "comments_removed", "processing_instructions_removed",
    "cdata_removed", "doctypes_removed", "nul_bytes_removed", "dropped_text_chars",
}
COUNT_FIELDS = {
    "elements_allowed", "elements_stripped", "elements_dropped", "attributes_allowed",
    "attributes_dropped", "duplicate_attributes", "urls_blocked",
}
# Something for every field to count.
BUSY = (
    "<!DOCTYPE html><?pi?><![CDATA[x]]><!--c--><p title=a title=b onclick=x>a\x00b</p>"
    "<blink>c</blink><a href='javascript:alert(1)'>d</a><script>alert(1)</script>"
)


class AuditReportTests(unittest.TestCase):
    def test_field_names_and_types(self):
        hints = typing.get_type_hints(AuditReport)
        self.assertEqual(set(hints), INT_FIELDS | COUNT_FIELDS | {"output"})
        report = audit_html(BUSY)
        for name in INT_FIELDS:
            self.assertIs(hints[name], int, name)
            self.assertIs(type(getattr(report, name)), int, name)
        for name in COUNT_FIELDS:
            self.assertEqual(hints[name], typing.Dict[str, int], name)
            self.assertIs(type(getattr(report, name)), dict, name)
        self.assertIs(hints["output"], str)

    def test_every_field_is_filled(self):
        report = audit_html(BUSY)
        for field in dataclasses.fields(report):
            self.assertTrue(getattr(report, field.name), field.name)
        self.assertEqual(report.input_length, len(BUSY))
        self.assertEqual(report.output_length, len(report.output))
        self.assertEqual(report.elements_stripped, {"blink": 1})
        self.assertEqual(report.duplicate_attributes, {"title": 1})
        self.assertEqual(report.urls_blocked, {"href": 1})

    def test_inspect_html_keeps_its_dictionary(self):
        for policy in ("prose", "basic", "strict"):
            for source in ("", "plain", BUSY):
                with self.subTest(policy=policy, source=source):
                    result = inspect_html(source, policy)
                    self.assertIs(type(result), dict)
                    self.assertEqual(result, audit_html(source, policy).as_dict())
                    self.assertEqual(result, Sanitizer(policy).inspect(source))
        # The order of the keys shows in printed JSON.
        self.assertEqual(list(inspect_html("")), [
            "input_length", "output_length", "output", "tokens", "elements_allowed", "elements_stripped",
            "elements_dropped", "attributes_allowed", "attributes_dropped", "duplicate_attributes",
            "urls_blocked", "comments_removed", "processing_instructions_removed", "cdata_removed",
            "doctypes_removed", "nul_bytes_removed", "dropped_text_chars",
        ])

    def test_json_round_trip(self):
        report = audit_html(BUSY)
        self.assertEqual(AuditReport(**json.loads(json.dumps(report.as_dict()))), report)

    def test_report_is_frozen_and_as_dict_is_a_copy(self):
        report = audit_html(BUSY)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            report.output = "x"
        report.as_dict()["elements_allowed"].clear()
        self.assertTrue(report.elements_allowed)

    def test_input_must_be_a_string(self):
        with self.assertRaises(HtmlCleanError):
            audit_html(b"<p>x</p>")


if __name__ == "__main__":
    unittest.main()
