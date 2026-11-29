import json
import logging
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / 'reporting' / 'ssh_crypto.py'
GENERATOR = ROOT / 'reporting' / 'generate.py'


def write_inventory(directory, address, port, method='probed'):
    version = 6 if ':' in address else 4
    (directory / 'nmap.xml').write_text(f'''
        <nmaprun scanner="nmap"><host><address addr="{address}" addrtype="ipv{version}"/>
        <ports><port protocol="tcp" portid="{port}"><state state="open"/>
        <service name="ssh" method="{method}"/></port></ports></host>
        <runstats><finished exit="success"/></runstats></nmaprun>
    ''')


class SSHCryptoTests(unittest.TestCase):
    def test_inventory_must_contain_the_exact_probed_endpoint(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for address, port, method in (
                ('2001:db8::1', 2222, 'table'),
                ('2001:db8::1', 22, 'probed'),
                ('2001:db8::2', 2222, 'probed'),
            ):
                with self.subTest(address=address, port=port, method=method):
                    write_inventory(directory, address, port, method)
                    process = subprocess.run(
                        [sys.executable, str(RUNNER), tmp, '[2001:db8::1]:2222', '1'],
                        check=True, capture_output=True, timeout=5,
                    )
                    self.assertIn(b'No matching probed open SSH service', process.stdout)
                    self.assertFalse((directory / 'ssh-audit-raw.json').exists())

    def test_tool_findings_and_exit_code_in_offline_reports(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write_inventory(directory, '2001:db8::1', 2222)
            binary = directory / 'ssh-audit'
            binary.write_text("""#!/bin/sh
[ "$*" = "-j -n --skip-rate-test -6 -p 2222 -t 3 2001:db8::1" ] || exit 99
printf '%s\n' '{"kex":[{"algorithm":"test-kex","notes":{"fail":["weak algorithm"]}}],"key":[],"enc":[],"mac":[]}'
exit 3
""")
            binary.chmod(0o700)
            env = {**os.environ, 'PATH': tmp + os.pathsep + os.environ['PATH']}
            subprocess.run([sys.executable, str(RUNNER), tmp, '[2001:db8::1]:2222', '3'],
                           check=True, env=env, capture_output=True, timeout=5)
            subprocess.run([sys.executable, str(GENERATOR), '--out', tmp, '--target',
                            'https://[2001:db8::1]'], check=True, capture_output=True, timeout=5)
            manifest = json.loads((directory / 'scan-manifest.json').read_text())
            self.assertEqual(manifest['ssh_audit']['exit_code'], 3)
            self.assertEqual(manifest['ssh_audit']['status'], 'COMPLETED')
            findings = json.loads((directory / 'findings.json').read_text())['findings']
            self.assertEqual(findings[0]['target'], 'ssh://[2001:db8::1]:2222')
            self.assertEqual(findings[0]['severity'], 'medium')
            for name in ('report.html', 'report.dokuwiki.txt'):
                self.assertIn('SSH kex: test-kex', (directory / name).read_text())

    @unittest.skipUnless(os.getenv('WEBSCANNER_LOOPBACK_SSH_TEST') == '1', 'requires an isolated loopback namespace')
    def test_pinned_tool_against_loopback_ssh(self):
        import paramiko

        self.assertIsNotNone(shutil.which('ssh-audit'))
        logging.getLogger('paramiko.transport').setLevel(logging.CRITICAL)
        key = paramiko.RSAKey.generate(2048)
        for family, address in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
            with self.subTest(address=address), TemporaryDirectory() as tmp, socket.socket(family) as listener:
                listener.bind((address, 0))
                listener.listen()
                listener.settimeout(0.2)
                port = listener.getsockname()[1]
                stop = threading.Event()
                transports = []

                def serve():
                    while not stop.is_set():
                        try:
                            connection, _ = listener.accept()
                        except TimeoutError:
                            continue
                        transport = paramiko.Transport(connection)
                        transports.append(transport)
                        transport.add_server_key(key)
                        transport.get_security_options().kex = (
                            'diffie-hellman-group14-sha256', 'diffie-hellman-group14-sha1',
                        )
                        transport.start_server(event=threading.Event(), server=paramiko.ServerInterface())

                worker = threading.Thread(target=serve, daemon=True)
                worker.start()
                try:
                    target = f'[{address}]:{port}' if family == socket.AF_INET6 else f'{address}:{port}'
                    output_name = Path(tmp).name
                    command = [
                        'bash', str(ROOT / 'scan.sh'), f'https://{target}', '-o', output_name,
                        '--ssh-audit-endpoint', target, '--ssh-audit-timeout', '8',
                        '--skip-ports', '--skip-fingerprint', '--skip-dns', '--skip-ssl',
                        '--skip-headers', '--skip-nikto', '--skip-cms', '--skip-nuclei',
                    ]
                    if family == socket.AF_INET6:
                        command = [
                            'bash', str(ROOT / 'scan.sh'), address, '-o', output_name,
                            '--profile', 'infra', '--infra-ports', str(port),
                            '--ssh-audit-endpoint', target, '--ssh-audit-timeout', '8',
                        ]
                    process = subprocess.run(command, capture_output=True, text=True, timeout=22)
                    self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
                    results = list((Path('/output') / output_name).glob('*/ssh-audit.json'))
                    self.assertEqual(len(results), 1, process.stdout + process.stderr)
                    directory = results[0].parent
                    summary = json.loads((directory / 'ssh-audit.json').read_text())
                    self.assertEqual(summary['status'], 'COMPLETED', summary)
                    self.assertIn(summary['exit_code'], (0, 2, 3))
                    raw = json.loads((directory / 'ssh-audit-raw.json').read_text())
                    self.assertEqual(raw['banner']['protocol'], '2.0')
                    manifest = json.loads((directory / 'scan-manifest.json').read_text())
                    self.assertEqual(manifest['ssh_audit']['status'], 'COMPLETED')
                finally:
                    stop.set()
                    worker.join(2)
                    for transport in transports:
                        transport.close()
