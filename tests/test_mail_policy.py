import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / 'reporting' / 'mail_policy.py'
GENERATOR = ROOT / 'reporting' / 'generate.py'


class MailPolicyTests(unittest.TestCase):
    def test_normalization_deduplication_and_target_binding(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / 'dns-policy.json').write_text(json.dumps({
                'schema_version': 1, 'domain': 'example.org', 'status': 'COMPLETED',
                'queries': [{'name': 'example.org.', 'type': 'TXT', 'status': 'NOERROR',
                             'records': ['"v=spf1 -all"', '"v=spf1 ~all"']}],
            }))
            (directory / 'checkdmarc.json').write_text(json.dumps({
                'schema_version': 1, 'domain': 'example.org', 'status': 'COMPLETED',
                'checks': [
                    {'policy': 'SPF', 'owner': 'example.org.', 'status': 'DUPLICATE'},
                    {'policy': 'TLS-RPT', 'owner': '_smtp._tls.example.org.', 'status': 'INVALID'},
                ],
            }))
            for target, expected in (
                ('https://example.org', ['spf-multiple', 'tls-rpt-invalid']),
                ('https://outside.example', []),
            ):
                subprocess.run([sys.executable, str(GENERATOR), '--out', tmp, '--target', target],
                               check=True, capture_output=True, timeout=10)
                findings = json.loads((directory / 'findings.json').read_text())['findings']
                self.assertEqual([item['template'] for item in findings], expected)
                if expected:
                    for name in ('report.html', 'report.dokuwiki.txt'):
                        self.assertIn('TLS-RPT: invalid', (directory / name).read_text())
                    manifest = json.loads((directory / 'scan-manifest.json').read_text())
                    self.assertEqual(manifest['mail_policy']['status'], 'COMPLETED')

    @unittest.skipUnless(importlib.util.find_spec('checkdmarc'), 'requires the pinned checkdmarc package')
    def test_pinned_parsers_and_explicit_dkim_lookup(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            records = {
                'example.org.': ['"v=spf1 include:outside.example -all"'],
                '_dmarc.example.org.': ['"v=DMARC1; p=reject"'],
                '_mta-sts.example.org.': ['"v=STSv1; id=20261129"'],
                '_smtp._tls.example.org.': ['"v=TLSRPTv1; rua=mailto:tls@example.org"'],
            }
            (directory / 'dns-policy.json').write_text(json.dumps({
                'schema_version': 1, 'domain': 'example.org',
                'queries': [{'name': name, 'type': 'TXT', 'status': 'NOERROR', 'records': txt}
                            for name, txt in records.items()],
            }))
            dig = directory / 'dig'
            dig.write_text("""#!/bin/sh
[ "$8" = "known._domainkey.example.org." ] || exit 99
printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n'
printf 'known._domainkey.example.org. 60 IN TXT "v=DKIM1; p=@@@"\n'
""")
            dig.chmod(0o700)
            env = {**os.environ, 'PATH': tmp + os.pathsep + os.environ['PATH']}
            result = subprocess.run([sys.executable, str(RUNNER), 'https://example.org', tmp, '--', 'known'],
                                    env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1, result.stderr)
            output = json.loads((directory / 'checkdmarc.json').read_text())
            self.assertEqual(output['status'], 'PARTIAL')
            self.assertEqual({item['policy']: item['status'] for item in output['checks']},
                             {'SPF': 'PARTIAL', 'DMARC': 'PARSED', 'MTA-STS': 'PARSED',
                              'TLS-RPT': 'PARSED', 'DKIM': 'INVALID'})
