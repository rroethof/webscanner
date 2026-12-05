import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "reporting"))
from assessment import export_assessment, cell, severity

class AssessmentTest(unittest.TestCase):
    def test_render(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict("os.environ", {}, clear=True):
            result = export_assessment(directory, {"target":"https://example.org", "scanners":[], "metrics":{}}, [{"id":"abc", "title":"Test", "severity":"high", "scanner":"nuclei"}])
            text = result.read_text()
            self.assertIn("severity-high", text)
            self.assertIn("TE VERIFIËREN", text)
            self.assertIn("Nog te beoordelen", text)
            self.assertIn("example.org", text)
    def test_escape(self):
        self.assertNotIn("</nowiki><", cell("</nowiki><script>"))
        self.assertEqual(severity("invalid"), severity("unknown"))

if __name__ == "__main__":
    unittest.main()
