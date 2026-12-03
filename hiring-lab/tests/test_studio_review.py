"""Regression tests for Markdown links, translations and shared buffer ranges."""

import unittest

from packs.studio import projects


class RunbookMapTests(unittest.TestCase):
    def test_exact_backtick_runs_keep_links_outside_spans(self):
        notes = {
            "Index.md": (
                "[[Start]] `one `` [[InsideOne]] `` two` [[Middle]]\n"
                "``three ` [[InsideTwo]] ` four\n"
                "[[Wrapped]] five`` [[End]]\n"
                "a lone ``` opener leaves [[Literal]] visible\n"
                "[[split `inline` target]] \\[[Escaped]]"
            ),
            **{f"{name}.md": "" for name in ("Start", "Middle", "End", "Literal")},
        }
        result = projects.runbook_map({"start": "Index.md", "notes": notes})
        self.assertEqual({
            "reachable": ["End.md", "Index.md", "Literal.md", "Middle.md", "Start.md"],
            "unreachable": [], "missing": [], "ambiguous": [],
        }, result)

    def test_inline_delimiters_do_not_pair_across_heading_or_list_item(self):
        result = projects.runbook_map({
            "start": "Index.md",
            "notes": {
                "Index.md": "unpaired `\n# [[Heading]]\n- [[First]] `\n- [[Second]]",
                "Heading.md": "", "First.md": "", "Second.md": "",
            },
        })
        self.assertEqual(["First.md", "Heading.md", "Index.md", "Second.md"], result["reachable"])
        self.assertEqual([], result["missing"])

    def test_fence_type_width_and_quote_scope(self):
        result = projects.runbook_map({
            "start": "Index.md",
            "notes": {
                "Index.md": (
                    "````text\n> [[QuotedInside]]\n```\n[[ShortClose]]\n"
                    "~~~~\n[[OtherFenceType]]\n```` extra\n[[CloseWithSuffix]]\n"
                    "`````\n[[AfterFence]]\n"
                    "> ~~~sample\n> > [[NestedQuoteInside]]\n> [[QuotedFenceInside]]\n"
                    "[[OutsideQuote]]\n~~~~\n[[UnclosedFence]]"
                ),
                "AfterFence.md": "", "OutsideQuote.md": "",
            },
        })
        self.assertEqual(["AfterFence.md", "Index.md", "OutsideQuote.md"], result["reachable"])
        self.assertEqual([], result["missing"])

    def test_list_fence_and_invalid_backtick_fence_info(self):
        result = projects.runbook_map({
            "start": "Index.md",
            "notes": {
                "Index.md": (
                    "10. ```md\n    [[InsideListFence]]\n    `````\n"
                    "[[AfterListFence]]\n\n```invalid`info [[Visible]]"
                ),
                "AfterListFence.md": "", "Visible.md": "",
            },
        })
        self.assertEqual(["AfterListFence.md", "Index.md", "Visible.md"], result["reachable"])
        self.assertEqual([], result["missing"])

    def test_exact_path_and_basename_have_different_lookup_rules(self):
        data = {
            "start": "Index.md",
            "notes": {
                "Index.md": (
                    "[[ops/Checklist.md|Ops]] [[/Checklist#Root]] [[./db/Checklist]] "
                    "[[Checklist.md]] [[missing/Checklist]] [[Ops/Checklist]]"
                ),
                "ops/Checklist.md": "", "db/Checklist.md": "", "Checklist.md": "",
            },
        }
        result = projects.runbook_map(data)
        self.assertEqual({
            "reachable": ["Checklist.md", "Index.md", "db/Checklist.md", "ops/Checklist.md"],
            "unreachable": [],
            "missing": [{"from": "Index.md", "target": "missing/Checklist"},
                        {"from": "Index.md", "target": "Ops/Checklist"}],
            "ambiguous": [{"from": "Index.md", "target": "Checklist", "candidates": [
                "Checklist.md", "db/Checklist.md", "ops/Checklist.md",
            ]}],
        }, result)
        data["notes"] = dict(reversed(list(data["notes"].items())))
        self.assertEqual(result, projects.runbook_map(data))


class StudioMeasurementTests(unittest.TestCase):
    def test_shared_buffer_bytes_count_once_with_three_references(self):
        data = {
            "buffers": [20, 10],
            "views": [
                {"id": "outer", "buffer": 0, "byteLength": 10},
                {"id": "left", "buffer": 0, "byteOffset": 2, "byteLength": 4},
                {"id": "right", "buffer": 0, "byteOffset": 4, "byteLength": 4},
                {"id": "touching", "buffer": 0, "byteOffset": 10, "byteLength": 3},
                {"id": "other", "buffer": 1, "byteOffset": 1, "byteLength": 9},
                {"id": "fractional", "buffer": 1, "byteOffset": 1.5, "byteLength": 1},
            ],
        }
        self.assertEqual({
            "outside_buffer": ["fractional"], "covered_bytes": [13, 9],
            "shared_reference_bytes": [6, 0], "unreferenced_bytes": [7, 1],
        }, projects.buffer_view_map(data))

    def test_nested_translation_fields_and_repeated_occurrences_are_compared(self):
        data = {
            "base": {"cost": "{cost:{width}.{precision}f} {width} {{currency}}"},
            "target": {"cost": "{cost:{width}.{digits}f} {{currency}}"},
        }
        self.assertEqual({
            "missing_keys": [], "extra_keys": [],
            "field_changes": [{"key": "cost", "missing": ["precision", "width"], "extra": ["digits"]}],
        }, projects.translation_contract(data))


if __name__ == "__main__":
    unittest.main()
