import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import unittest

FILE = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "scope_filter.py"
spec = importlib.util.spec_from_file_location("scope_filter", FILE)
scope_filter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scope_filter)


class ScopeFilterTests(unittest.TestCase):
    def test_same_origin_and_dedup(self):
        valid, rejected = scope_filter.filter_urls(
            "https://start.ds.spie-nl.com",
            [
                "https://start.ds.spie-nl.com/a?x=1#fragment",
                "https://start.ds.spie-nl.com/a?x=1",
                "https://start.ds.spie-nl.com/a?x=2",
                "https://cloud.ds.spie-nl.com/private",
                "https://start.ds.spie-nl.com.evil.example/x",
                "https://start.ds.spie-nl.com@evil.example/x",
                "https://start.ds.spie-nl.com:8443/admin",
                "http://start.ds.spie-nl.com/",
                "javascript:alert(1)",
            ],
        )
        self.assertEqual(valid, [
            "https://start.ds.spie-nl.com/a?x=1",
            "https://start.ds.spie-nl.com/a?x=2",
        ])
        self.assertEqual(len(rejected), 6)

    def test_explicit_port_and_case(self):
        valid, rejected = scope_filter.filter_urls(
            "https://EXAMPLE.org:8443/",
            ["https://example.org:8443/test", "https://example.org/test"],
        )
        self.assertEqual(valid, ["https://example.org:8443/test"])
        self.assertEqual(len(rejected), 1)

    def test_invalid_target(self):
        with self.assertRaises(ValueError):
            scope_filter.filter_urls("example.org", [])

    def test_rejects_ambiguous_and_different_origins(self):
        candidates = [
            "https://example.org:0/",
            "https://example.org:/",
            "https://example.org./",
            "https://exam\tple.org/",
            "https://example.org/path\\segment",
            " https://example.org/",
            "https://example.org/path\r",
            "https://example.org%2e/",
            "https://example.org:٤٤٣/",
        ]
        allowed, rejected = scope_filter.filter_urls("https://example.org", candidates)
        self.assertEqual(allowed, [])
        self.assertEqual(rejected, candidates)

    def test_ipv6_and_line_endings(self):
        allowed, rejected = scope_filter.filter_urls(
            "https://[2001:db8::1]:443/",
            [
                "https://[2001:DB8::1]/a\r\n",
                "https://[2001:db8::1]:443/b\n",
                "https://[2001:db8::1]extra/c\n",
            ],
        )
        self.assertEqual(allowed, ["https://[2001:DB8::1]/a", "https://[2001:db8::1]:443/b"])
        self.assertEqual(rejected, ["https://[2001:db8::1]extra/c"])

    def test_cli_does_not_split_embedded_carriage_return_into_urls(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source = root / "raw.txt"
            allowed = root / "allowed.txt"
            rejected = root / "rejected.txt"
            malformed = b"https://example.org/a\rhttps://example.org/b"
            source.write_bytes(malformed + b"\nhttps://example.org/c\r\n")
            subprocess.run(
                [sys.executable, str(FILE), "https://example.org",
                 str(source), str(allowed), str(rejected)],
                check=True,
                capture_output=True,
            )
            self.assertEqual(allowed.read_bytes(), b"https://example.org/c\n")
            self.assertEqual(rejected.read_bytes(), malformed + b"\n")


if __name__ == "__main__":
    unittest.main()
