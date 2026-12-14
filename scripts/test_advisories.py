"""Offline checks for the advisory inventory and its generated views."""

import importlib
import json
import tempfile
import unittest
from pathlib import Path

import advisories

update = importlib.import_module("update-cve-tracker")


class AdvisoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "docs").mkdir()
        for name in ("README.md", "docs/cve-tracker.md"):
            (self.root / name).write_text(
                f"intro\n{advisories.BEGIN}\n{advisories.END}\nappendix\n", encoding="utf-8"
            )
        self.record = {
            "id": "CVE-2025-0001",
            "url": "https://github.com/advisories/GHSA-2222-3333-4444",
            "product": "Example",
            "score": "High",
            "status": "full",
            "assessment": "Example assessment",
        }
        self.data = {"updated": "2026-03-01", "records": [self.record]}

    def test_round_trip(self):
        self.data["records"].append(
            update.pending_record(
                {
                    "id": "CVE-2025-0002",
                    "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-0002",
                    "product": "Sample",
                    "description": "First | second\nline",
                    "score": 8.0,
                    "source": "NVD",
                    "cwes": [],
                }
            )
        )
        advisories.generate(self.data, root=self.root, save_inventory=True)
        data = json.loads((self.root / "docs/advisories.json").read_text(encoding="utf-8"))
        self.assertEqual(self.data, data)
        advisories.generate(data, root=self.root, check=True)
        views = advisories.render(data, self.root)
        self.assertIn("**1**", views["docs/cve-tracker.md"])
        self.assertIn(r"First \| second line", views["docs/cve-tracker.md"])
        self.assertNotIn("CVE-2025-0002", views["docs/cve-reference.md"])
        self.assertTrue(views["README.md"].startswith("intro\n"))
        self.assertTrue(views["README.md"].endswith("appendix\n"))

    def test_duplicate_primary_or_alias(self):
        for key in ("CVE-2025-0001", "GHSA-2222-3333-4444"):
            other = dict(self.record, id=key, url=f"https://github.com/advisories/{key}")
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "duplicate"):
                advisories.validate(dict(self.data, records=[self.record, other]), self.root)

    def test_mismatched_source(self):
        self.record["url"] = "https://nvd.nist.gov/vuln/detail/CVE-2025-0003"
        with self.assertRaisesRegex(ValueError, "invalid advisory URL"):
            advisories.validate(self.data, self.root)

    def test_invalid_markers(self):
        for text in ("", advisories.END + advisories.BEGIN, advisories.BEGIN * 2 + advisories.END):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "markers"):
                advisories.section(text, "summary")

    def test_assessment_and_test_references(self):
        del self.record["assessment"]
        with self.assertRaisesRegex(ValueError, "missing assessment"):
            advisories.validate(self.data, self.root)
        self.record["assessment"] = "Example"
        self.record["tests"] = ["sample_test.go#TestExample"]
        with self.assertRaisesRegex(ValueError, "missing test file"):
            advisories.validate(self.data, self.root)
        test = self.root / "sample_test.go"
        test.write_text("func TestExampleOther(t *testing.T) {}\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "missing test"):
            advisories.validate(self.data, self.root)
        test.write_text("func TestExample(t *testing.T) {}\n", encoding="utf-8")
        advisories.validate(self.data, self.root)

    def test_archive_preserves_counts(self):
        self.record["vendor"] = "Patched: 1.0"
        self.assertEqual(update.archive_resolved(self.data["records"], self.data["updated"]), 1)
        self.assertEqual(update.archive_resolved(self.data["records"], self.data["updated"]), 0)
        views = advisories.render(self.data, self.root)
        self.assertIn("**1**", views["docs/cve-tracker.md"])
        self.assertNotIn(self.record["id"], views["docs/cve-tracker.md"])
        for name in ("docs/cve-reference.md", "docs/cve-tracker-archive.md"):
            self.assertEqual(views[name].count(self.record["id"]), 1)
        self.record["status"] = "partial"
        with self.assertRaisesRegex(ValueError, "archiv"):
            advisories.validate(self.data, self.root)

    def test_check_detects_drift_without_writing(self):
        advisories.generate(self.data, root=self.root)
        for name, text in advisories.render(self.data, self.root).items():
            file = self.root / name
            changed = (
                text.replace("2026-03-01", "2026-03-02") if name.endswith("tracker.md") else text.upper()
            )
            if name == "README.md":
                changed = text.replace("**1 ", "**2 ")
            file.write_text(changed, encoding="utf-8")
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "stale views"):
                advisories.generate(self.data, root=self.root, check=True)
            self.assertEqual(file.read_text(encoding="utf-8"), changed)
            file.write_text(text, encoding="utf-8")
