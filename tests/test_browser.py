import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

REPORTING = Path(__file__).resolve().parents[1] / 'reporting'


class BrowserTests(unittest.TestCase):
    def test_report_merges_only_the_matching_missing_csp_rule(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp)
            target = 'https://fixture.example'
            (out / 'browser.json').write_text(json.dumps({
                'origin': target, 'status': 'COMPLETED', 'findings': [
                    {'id': 'browser-csp', 'template': 'browser-csp-missing', 'scanner': 'playwright',
                     'target': target, 'title': 'Missing CSP', 'severity': 'low'},
                ],
            }))
            (out / 'nuclei.json').write_text(json.dumps({
                'template-id': 'http-missing-security-headers',
                'matcher-name': 'content-security-policy', 'matched-at': target + '/',
            }) + '\n')
            subprocess.run([sys.executable, str(REPORTING / 'generate.py'), '--out', tmp, '--target', target],
                           check=True, capture_output=True, timeout=8)
            findings = json.loads((out / 'findings.json').read_text())['findings']
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]['browser_evidence'], ['browser.json'])
            for name in ('report.html', 'report.dokuwiki.txt'):
                self.assertIn('Browserobservaties', (out / name).read_text())

    def test_origin_and_method_gate(self):
        code = """
from browser import origin, request_allowed
expected = origin('https://example.org')
assert request_allowed('https://example.org:443/app.js', 'GET', expected)
for url, method in [('https://example.org/app.js', 'POST'),
                    ('https://example.org:444/app.js', 'GET'),
                    ('http://example.org/app.js', 'GET'),
                    ('https://example.org@outside.example/app.js', 'GET')]:
    assert not request_allowed(url, method, expected)
"""
        subprocess.run([sys.executable, '-c', code], cwd=REPORTING, check=True, timeout=5)

    @unittest.skipUnless(os.getenv('WEBSCANNER_BROWSER_TEST') and importlib.util.find_spec('playwright'),
                         'requires a sandboxed Chromium in a loopback network namespace')
    def test_real_browser_blocks_out_of_scope_and_mutating_requests(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading

        received = []

        class Fixture(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                received.append(self.path)
                if self.path == '/redirect':
                    self.send_response(302)
                    self.send_header('Location', '/unapproved-navigation?token=secret-fixture')
                    self.end_headers()
                    return
                if self.path == '/':
                    content_type = 'text/html'
                    body = b'<script src="/app.js"></script><img src="http://127.0.0.1:1/outside?private=hidden">'
                elif self.path == '/app.js':
                    content_type = 'application/javascript'
                    body = (b'/*! jQuery v1.5.0 */ fetch("/api?token=secret-fixture");'
                            b'fetch("/mutation", {method:"POST", body:"secret-fixture"});'
                            b'new WebSocket("ws://" + location.host + "/socket");console.error("secret-fixture");')
                else:
                    content_type = 'application/json'
                    body = b'{}'
                self.send_response(200)
                self.send_header('Content-Type', content_type)
                self.send_header('Set-Cookie', 'session=secret-fixture; HttpOnly; SameSite=Lax')
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                received.append(self.path)
                self.send_error(405)

        with ThreadingHTTPServer(('127.0.0.1', 0), Fixture) as server, TemporaryDirectory() as tmp:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            target = f'http://127.0.0.1:{server.server_port}'
            try:
                try:
                    result = subprocess.run(
                        [sys.executable, str(REPORTING / 'browser.py'), target, '127.0.0.1', tmp,
                         '--chromium', os.environ['WEBSCANNER_BROWSER_TEST']],
                        capture_output=True, text=True, timeout=25,
                    )
                except subprocess.TimeoutExpired as exc:
                    self.fail(f'Browser timed out: {exc.stdout!r}, {exc.stderr!r}, received={received}')
                raw = (Path(tmp) / 'browser.json').read_text()
                report = json.loads(raw)
                self.assertEqual(report['status'], 'PARTIAL', (report, result.stdout, result.stderr))
                self.assertTrue(report['document_loaded'])
                self.assertEqual(report['javascript_assets'], 1)
                self.assertGreater(report['console_errors'], 0)
                self.assertEqual(report['websocket_attempts'], 1)
                self.assertGreaterEqual(report['blocked'], 2)
                self.assertIn('/api?token=secret-fixture', received)
                self.assertNotIn('/mutation', received)
                self.assertNotIn('secret-fixture', raw)
                self.assertNotIn('/outside', raw)
                self.assertTrue(list((Path(tmp) / 'javascript').glob('*.js')))
                metadata = (Path(tmp) / 'browser-headers.har').read_text()
                self.assertNotIn('secret-fixture', metadata)
                self.assertEqual(json.loads(metadata)['log']['entries'][0]['request']['url'], target + '/')
                redirect_out = Path(tmp) / 'redirect'
                redirect_out.mkdir()
                subprocess.run([sys.executable, str(REPORTING / 'browser.py'), target + '/redirect',
                                '127.0.0.1', str(redirect_out), '--chromium',
                                os.environ['WEBSCANNER_BROWSER_TEST']],
                               capture_output=True, timeout=15)
                redirect = (redirect_out / 'browser.json').read_text()
                self.assertEqual(json.loads(redirect)['redirects'], 1)
                self.assertFalse(any(path.startswith('/unapproved-navigation') for path in received))
                self.assertNotIn('secret-fixture', redirect)
            finally:
                server.shutdown()
                thread.join(3)
