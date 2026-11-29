import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

REPORTING = Path(__file__).resolve().parents[1] / 'reporting'
TARGET = 'https://fixture.example'
DATABASE_REVISION = '02cd356e6fe5600dc1dbc54b599eba95fad8b601'


class RetireIntegrationTests(unittest.TestCase):
    def test_same_asset_cve_is_correlated_across_sources(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp)
            asset_url = TARGET + '/app.min.js'
            cve = 'CVE-2011-4969'
            item = {'id': 'retire-example', 'scanner': 'retirejs', 'title': 'Example advisory',
                    'target': asset_url, 'severity': 'medium', 'component': 'jquery', 'version': '1.5.0',
                    'confidence': 'medium', 'cve': [cve], 'cwe': ['CWE-79'], 'asset': {'url': asset_url}}
            (out / 'retirejs.json').write_text(json.dumps({
                'target': TARGET, 'database_revision': DATABASE_REVISION,
                'status': 'COMPLETED', 'findings': [item],
            }))
            (out / 'nuclei.json').write_text(json.dumps({
                'matched-at': asset_url, 'template-id': 'fixture',
                'info': {'classification': {'cve-id': [cve]}},
            }) + '\n')
            (out / 'osv_scanner.json').write_text(json.dumps({'results': [{'packages': [{
                'package': {'ecosystem': 'npm', 'name': 'jquery', 'version': '1.5.0'},
                'vulnerabilities': [{'id': 'TEST-1', 'aliases': [cve]}],
            }]}]}))
            subprocess.run([sys.executable, str(REPORTING / 'generate.py'), '--out', tmp, '--target', TARGET],
                           check=True, capture_output=True, timeout=10)
            result = json.loads((out / 'findings.json').read_text())['findings']
            self.assertEqual(len(result), 1)
            evidence = result[0]['corroboration'][0]
            self.assertEqual(evidence['dependency_evidence']['cve'], [cve])
            for report in ('report.html', 'report.dokuwiki.txt'):
                self.assertIn('Retire.js' if report.endswith('.html') else 'retirejs-raw.json',
                              (out / report).read_text())

    @unittest.skipUnless(shutil.which('retire') and os.getenv('RETIREJS_DATABASE'),
                         'requires Retire.js and the pinned local database')
    def test_real_retire_static_scan_with_scope_and_limits(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, out = root / 'assets', root / 'run'
            source.mkdir()
            out.mkdir()
            code = '/*! jQuery v1.5.0 */throw new Error("must never execute");'
            (source / 'app.min.js').write_text(code)
            (source / 'outside.js').write_text(code)
            (source / 'large.js').write_text(code * 64)
            (source / 'alias.js').symlink_to(source / 'app.min.js')
            (source / '.webscanner-assets.json').write_text(json.dumps({
                'app.min.js': TARGET + '/app.min.js',
                'outside.js': 'https://outside.example/app.js',
            }))
            run = subprocess.run([sys.executable, str(REPORTING / 'retirejs.py'), str(source), str(out),
                                  TARGET, '256'], capture_output=True, text=True, timeout=15)
            self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
            result = json.loads((out / 'retirejs.json').read_text())
            self.assertEqual(result['status'], 'PARTIAL', result)
            self.assertEqual(result['files'], 1)
            self.assertEqual(result['skipped_files'], 3)
            self.assertEqual(result['tool_exit_code'], 13)
            self.assertEqual(result['version'], '6.1.2')
            self.assertTrue((out / 'retirejs-raw.json').is_file())
            self.assertTrue(any('CVE-2011-4969' in finding['cve'] and 'CWE-79' in finding['cwe']
                                and finding['target'] == TARGET + '/app.min.js'
                                for finding in result['findings']), result)
