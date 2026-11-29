import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCAN = Path(__file__).resolve().parents[1] / 'scan.sh'
DIG_FIXTURE = """#!/bin/sh
case "$8" in
    example.org.)
        printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n'
        if [ "${10}" = CAA ]; then
            printf 'example.org. 60 IN CAA 0 issue "ca.example"\n'
            printf 'other.example. 60 IN CAA 0 issue "other.example"\n'
        fi
        ;;
    _dmarc.example.org.)
        printf ';; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1\n'
        ;;
    _mta-sts.example.org.)
        printf ';; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1\n'
        ;;
    _smtp._tls.example.org.)
        printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n'
        ;;
    *) exit 99 ;;
esac
"""


class DNSPolicyTests(unittest.TestCase):
    def test_cli_reports_partial_and_filters_answer_owner(self):
        with tempfile.TemporaryDirectory() as directory:
            dig = Path(directory) / 'dig'
            dig.write_text(DIG_FIXTURE, encoding='utf-8')
            dig.chmod(0o700)
            env = {**os.environ, 'PATH': directory + os.pathsep + os.environ['PATH']}
            result = subprocess.run(
                ['bash', str(SCAN), '--dns-policy', 'Example.ORG.'],
                env=env, capture_output=True, text=True, timeout=10,
            )
        self.assertEqual(result.returncode, 1, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(output['status'], 'PARTIAL')
        self.assertEqual(output['domain'], 'example.org')
        self.assertEqual([q['status'] for q in output['queries']],
                         ['NOERROR', 'NOERROR', 'NXDOMAIN', 'SERVFAIL', 'NOERROR'])
        self.assertEqual(output['queries'][0]['records'], ['0 issue "ca.example"'])

    def test_dns_findings_are_exported_and_bound_to_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = {
                'schema_version': 1, 'domain': 'example.org', 'status': 'PARTIAL',
                'queries': [
                    {'name': 'example.org.', 'type': 'TXT', 'status': 'NOERROR',
                     'records': ['"v=spf" "1 -all"', '"v=spf1 ~all"', '"unrelated"']},
                    {'name': '_dmarc.example.org.', 'type': 'TXT', 'status': 'SERVFAIL',
                     'records': ['"v=DMARC1; p=none"', '"v=DMARC1; p=reject"']},
                ],
            }
            (root / 'dns-policy.json').write_text(json.dumps(evidence), encoding='utf-8')
            generator = SCAN.parent / 'reporting' / 'generate.py'
            for target, status, count in (
                ('https://example.org:8443', 'PARTIAL', 1),
                ('https://different.example.org', 'INVALID', 0),
            ):
                subprocess.run([sys.executable, str(generator), '--out', directory,
                                '--target', target], check=True, capture_output=True)
                manifest = json.loads((root / 'scan-manifest.json').read_text())
                findings = json.loads((root / 'findings.json').read_text())['findings']
                self.assertEqual(manifest['dns_policy']['status'], status)
                self.assertEqual(manifest['metrics']['nuclei_findings'], 0)
                self.assertEqual(len(findings), count)
                if count:
                    self.assertEqual(findings[0]['template'], 'spf-multiple')
                    for report in ('report.html', 'report.dokuwiki.txt'):
                        self.assertIn('Meerdere SPF-records', (root / report).read_text())

    def test_cli_rejects_ip_and_url(self):
        for target in ['192.0.2.1', 'https://example.org', 'bad..example.org']:
            with self.subTest(target=target):
                result = subprocess.run(
                    ['bash', str(SCAN), '--dns-policy', target],
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, 2)
                self.assertFalse(result.stdout)
