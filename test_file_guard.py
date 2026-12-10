import json, tempfile, unittest
from pathlib import Path
from file_guard import record, compare, read_file
class FileGuardTest(unittest.TestCase):
    def test_roundtrip_and_change(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"sample.txt"; m=Path(d)/"manifest.json"
            p.write_text("fictional sample")
            m.write_text(json.dumps(record(p)))
            self.assertTrue(compare(p,m)["matches"])
            p.write_text("updated sample")
            self.assertFalse(compare(p,m)["matches"])
    def test_reject_bad_manifest_and_link(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"sample.txt"; p.write_text("fixture")
            a=Path(d)/"link"; a.symlink_to(p)
            with self.assertRaises(ValueError): record(a)
            with self.assertRaises(ValueError): read_file(p,3)
            with self.assertRaises(ValueError): compare(p,p)
