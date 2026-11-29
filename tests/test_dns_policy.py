import json
import os
from pathlib import Path
import subprocess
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

    def test_cli_rejects_ip_and_url(self):
        for target in ['192.0.2.1', 'https://example.org', 'bad..example.org']:
            with self.subTest(target=target):
                result = subprocess.run(
                    ['bash', str(SCAN), '--dns-policy', target],
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, 2)
                self.assertFalse(result.stdout)
