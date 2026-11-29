import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
TARGET = 'https://fixture.example'
DESCRIPTION = 'Ronny WebScanner - Remote Web Application & Infrastructure Security Assessment Framework'


def fixture():
    return {'log': {'version': '1.2', 'creator': {'name': 'fixture', 'version': '1'}, 'entries': [
        {'request': {'url': TARGET + '/?token=secret-fixture', 'method': 'GET',
                     'headers': [{'name': 'Authorization', 'value': 'secret-fixture'}]},
         'response': {'status': 200, 'headers': [
             {'name': 'Content-Type', 'value': 'text/html'},
             {'name': 'Set-Cookie', 'value': 'token=secret-fixture'},
         ], 'content': {'text': 'secret-fixture'}}},
        {'request': {'url': 'https://outside.example/', 'method': 'GET'}, 'response': {'status': 200}},
    ]}}


class ZapPassiveTests(unittest.TestCase):
    def test_development_version_in_cli_and_manifest(self):
        result = subprocess.run(['bash', str(ROOT / 'scan.sh'), '--version'], capture_output=True,
                                text=True, check=True)
        self.assertEqual(result.stdout.strip(), '1.2.0-dev')
        with TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, str(ROOT / 'reporting' / 'generate.py'), '--out', tmp,
                            '--target', TARGET], capture_output=True, check=True)
            manifest = json.loads((Path(tmp) / 'scan-manifest.json').read_text())
            self.assertEqual(manifest['version'], '1.2.0-dev')
            self.assertEqual(manifest['description'], DESCRIPTION)

    def test_plan_import_sanitization_and_reporting(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            archive = directory / 'fixture.har'
            archive.write_text(json.dumps(fixture()))
            wrapper = directory / 'zap.sh'
            wrapper.write_text(f'#!/bin/sh\nexec {sys.executable} "$ZAP_FIXTURE" "$@"\n')
            wrapper.chmod(0o700)
            stub = directory / 'zap_fixture.py'
            stub.write_text("""
import json, pathlib, sys
plan = json.loads(pathlib.Path(sys.argv[-1]).read_text())
assert [job['type'] for job in plan['jobs']] == ['passiveScan-config', 'import', 'passiveScan-wait', 'report']
imp = plan['jobs'][1]['parameters']
assert imp['sendRequests'] is False and imp['maxMessages'] == 1
archive = pathlib.Path(imp['fileName']).read_text()
assert 'secret-fixture' not in archive and 'outside.example' not in archive
assert json.loads(archive)['log']['entries'][0]['request']['url'] == 'https://fixture.example/'
out = pathlib.Path(plan['jobs'][3]['parameters']['reportDir'])
(out / 'zap-passive-raw.json').write_text(json.dumps({'site': [{'alerts': [
    {'alertRef':'10038-1','riskcode':'2','name':'CSP Header Not Set','cweid':'693',
     'instances':[{'uri':'https://fixture.example/'},{'uri':'https://outside.example/'}]}
]}]}))
""")
            env = {**os.environ, 'PATH': str(directory) + os.pathsep + os.environ['PATH'],
                   'ZAP_FIXTURE': str(stub)}
            (directory / 'endpoints.txt').write_text(TARGET + '/\n' + TARGET + '/other\n')
            result = self.invoke(directory, archive, env)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            subprocess.run([sys.executable, str(ROOT / 'reporting' / 'generate.py'), '--out', tmp,
                            '--target', TARGET], capture_output=True, check=True, timeout=10)
            report = json.loads((directory / 'scan-manifest.json').read_text())['zap_passive']
            self.assertEqual(report['discovered_with_evidence'], 1)
            self.assertEqual(report['discovered_without_evidence'], 1)
            findings = json.loads((directory / 'findings.json').read_text())['findings']
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]['cwe'], ['CWE-693'])
            for name in ('report.html', 'report.dokuwiki.txt'):
                self.assertIn('Passieve ZAP-analyse', (directory / name).read_text())

    @unittest.skipUnless(os.getenv('WEBSCANNER_ZAP_TEST') == '1', 'requires real ZAP in a loopback namespace')
    def test_real_zap_import_and_passive_alert(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            archive = directory / 'fixture.har'
            archive.write_text(json.dumps(fixture()))
            result = self.invoke(directory, archive, os.environ)
            report = json.loads((directory / 'zap-passive.json').read_text())
            self.assertEqual(report['status'], 'PARTIAL', (report, result.stdout, result.stderr))
            self.assertEqual(report['tool_exit_code'], 0, (report, result.stdout, result.stderr))
            self.assertTrue(any(item['template'] == 'zap-10038-1' for item in report['findings']),
                            (report, result.stdout, result.stderr))

    def invoke(self, directory, archive, env):
        return subprocess.run([sys.executable, str(ROOT / 'reporting' / 'zap_passive.py'), TARGET,
                               str(directory), str(archive)], capture_output=True, text=True,
                              env=env, timeout=45)
