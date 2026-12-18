import json
import unittest

from scripts.reviewed_status import status_patch


class ReviewedStatusTests(unittest.TestCase):
    def setUp(self):
        self.row = {"id": "demo-1", "status": "open", "title": "表示"}
        self.next = {"id": "demo-2", "status": "open"}
        self.old = json.dumps(self.row) + "\n" + json.dumps(self.next) + "\n"

    def patch(self, *updates, selected=("demo-1",)):
        return status_patch(self.old, map(json.dumps, updates), selected)

    def test_only_selected_public_status_changes(self):
        patch = self.patch(
            {"id": "demo-3", "title": "excluded"},
            {**self.next, "notes": "unselected"},
            {**self.row, "status": "blocked", "notes": "判定待ち"},
        )
        self.assertIn('"notes":"判定待ち"', patch)
        self.assertIn('"status":"blocked"', patch)
        self.assertNotIn("unselected", patch)
        self.assertNotIn("excluded", patch)
        self.assertEqual(self.patch(self.row), "")

    def test_missing_and_duplicate_ids_do_not_produce_partial_changes(self):
        with self.assertRaises(ValueError):
            self.patch(self.row, self.row)
        with self.assertRaises(ValueError):
            self.patch(self.next)
        with self.assertRaises(ValueError):
            self.patch({"id": "demo-3", "status": "closed"}, selected=("demo-3",))
        with self.assertRaises(ValueError):
            self.patch(self.row, selected=())

    def test_unrelated_changes_require_separate_review(self):
        for row in [self.row | {"comments": []}, self.row | {"title": "changed"},
                    self.row | {"status": None}, self.row | {"notes": {"unrelated": 1}},
                    {"id": "demo-1", "status": "open"}]:
            with self.subTest(row=row), self.assertRaises(ValueError):
                self.patch(row)
