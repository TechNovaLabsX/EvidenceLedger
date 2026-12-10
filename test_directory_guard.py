import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from directory_guard import compare_directory, record_directory


class DirectoryGuardTests(unittest.TestCase):
    def test_nested_changes(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            root = base / "root"
            root.mkdir()
            (root / "nested").mkdir()
            (root / "nested" / "edit.txt").write_text("first")
            (root / "gone.txt").write_text("gone")
            (root / "same.txt").write_text("same")
            baseline = base / "baseline.json"
            recorded = record_directory(root)
            self.assertEqual(list(recorded["files"]), ["gone.txt", "nested/edit.txt", "same.txt"])
            self.assertNotIn(str(root), json.dumps(recorded))
            baseline.write_text(json.dumps(recorded))
            self.assertTrue(compare_directory(root, baseline)["matches"])
            (root / "added.txt").write_text("new")
            (root / "gone.txt").unlink()
            (root / "nested" / "edit.txt").write_text("other")
            self.assertEqual(compare_directory(root, baseline), {
                "matches": False, "added": ["added.txt"], "removed": ["gone.txt"],
                "changed": ["nested/edit.txt"], "unchanged_count": 1})

    def test_symlink_and_limits(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            real = root / "file"
            real.write_bytes(b"fixture")
            link = root / "link"
            link.symlink_to(real)
            with self.assertRaises(ValueError):
                record_directory(root)
            link.unlink()
            with patch("directory_guard.MAX_TOTAL", 1):
                with self.assertRaises(ValueError):
                    record_directory(root)

    def test_reject_path_like_baseline_records(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            outside = root / "invalid.json"
            outside.write_text(json.dumps({"format": "file-guard-directory-v1",
                "files": {"../other": {"bytes": 0, "sha256": "0" * 64}}}))
            with self.assertRaises(ValueError):
                compare_directory(root, outside)
