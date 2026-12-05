import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "reporting"))
from assessment import export_assessment, cell, severity, resolve_host_config

class AssessmentTest(unittest.TestCase):
    def test_render(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict("os.environ", {}, clear=True):
            result = export_assessment(directory, {"target":"https://example.org", "scanners":[], "metrics":{}}, [{"id":"abc", "title":"Test", "severity":"high", "scanner":"nuclei"}])
            text = result.read_text()
            self.assertIn("severity-high", text)
            self.assertIn("TE VERIFIËREN", text)
            self.assertIn("Nog te beoordelen", text)
            self.assertIn("example.org", text)
    def test_host_config_precedence(self):
        config = {"author": "Global", "hosts": {
            "*.example.org": {"shared_services": [22], "author": "Wildcard"},
            "*.sub.example.org": {"author": "Nested"},
            "app.sub.example.org": {"shared_services": []},
        }}
        self.assertEqual(resolve_host_config(config, "APP.SUB.EXAMPLE.ORG.")["author"], "Nested")
        self.assertEqual(resolve_host_config(config, "app.sub.example.org")["shared_services"], [])
        self.assertEqual(resolve_host_config(config, "other.example.org")["shared_services"], [22])
        for host in ("example.org", "notexample.org", "app.example.org.invalid"):
            self.assertEqual(resolve_host_config(config, host)["author"], "Global")
            self.assertNotIn("shared_services", resolve_host_config(config, host))
    def test_escape(self):
        self.assertNotIn("</nowiki><", cell("</nowiki><script>"))
        self.assertEqual(severity("invalid"), severity("unknown"))

if __name__ == "__main__":
    unittest.main()
