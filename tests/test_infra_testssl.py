import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

SCAN = Path(__file__).resolve().parents[1] / 'scan.sh'


class InfrastructureTestsslTests(unittest.TestCase):
    def test_starttls_modes_pinning_findings_and_evidence(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            tool = root / 'testssl.sh'
            tool.write_text("""#!/bin/bash
set -eu
port="${!#}"
port="${port##*:}"
case "$port" in
    25) expected=smtp ;; 110) expected=pop3 ;; 143) expected=imap ;;
    21) expected=ftp ;; 389) expected=ldap ;; *) exit 99 ;;
esac
[[ $PHONE_OUT == false && $OFFENSIVE == false && -z ${HTTPS_PROXY+x} ]]
while (( $# )); do
    case "$1" in
        --ip) [[ $2 == '[::1]' ]]; shift ;;
        --nodns) [[ $2 == none ]]; shift ;;
        --starttls) [[ $2 == "$expected" ]]; mode=$2; shift ;;
        --openssl) wrapper=$2; shift ;;
        --jsonfile) output=$2; shift ;;
    esac
    shift
done
[[ -n $mode ]]
if "$wrapper" s_client -connect '[::2]:444' </dev/null; then exit 98; fi
if "$wrapper" s_client -quic -connect "[::1]:$port" </dev/null; then exit 97; fi
printf '[{"id":"TLS1","ip":"fixture.example/::1","port":"%s","severity":"MEDIUM","finding":"offered"},' "$port" >"$output"
printf '{"id":"TLS1","ip":"fixture.example/::1","port":"%s","severity":"MEDIUM","finding":"offered"},' "$port" >>"$output"
printf '{"id":"cert_notAfter","ip":"fixture.example/::1","port":"%s","severity":"WARN","finding":"not tested"}]\n' "$port" >>"$output"
""")
            tool.chmod(0o700)
            services = {'25': 'smtp', '110': 'pop3', '143': 'imap', '21': 'ftp', '389': 'ldap'}
            scope = root / 'scope.json'
            scope.write_text(json.dumps({'schema_version': 1, 'target': 'fixture.example',
                                         'address': '::1', 'tcp_ports': list(map(int, services)),
                                         'testssl': services}))
            evidence = root / 'nmap.xml'
            ports = ''.join(f'<port protocol="tcp" portid="{port}"><state state="open"/></port>'
                            for port in services)
            evidence.write_text('<nmaprun scanner="nmap"><host><address addr="::1" addrtype="ipv6"/>'
                                f'<ports>{ports}</ports></host><runstats><finished exit="success"/>'
                                '</runstats></nmaprun>')
            env = {**os.environ, 'PATH': tmp + os.pathsep + os.environ['PATH'],
                   'HTTPS_PROXY': 'http://outside.example'}
            run = subprocess.run(['bash', str(SCAN), '@' + str(scope), '--profile', 'infra',
                                  '--infra-discovery', str(evidence)], env=env, capture_output=True,
                                 text=True, timeout=15)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            directory = Path(run.stdout.split('Infrastructure assessment: ')[-1].strip())
            report = json.loads((directory / 'infrastructure.json').read_text())
            self.assertEqual({str(item['port']): item['mode'] for item in report['testssl']}, services)
            for item in report['testssl']:
                self.assertEqual(item['coverage']['certificate_validity'], 'NOT_TESTED')
                self.assertTrue((directory / item['source']).is_file())
            findings = json.loads((directory / 'findings.json').read_text())['findings']
            self.assertEqual(len(findings), 5)
            self.assertTrue(all(item['template'] == 'tls-1.0' for item in findings))
            for name in ('report.html', 'report.dokuwiki.txt'):
                self.assertIn('testssl.sh 389/tcp', (directory / name).read_text())
