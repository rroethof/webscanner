import json
import os
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
import unittest

SCAN = Path(__file__).resolve().parents[1] / 'scan.sh'


class InfrastructureTests(unittest.TestCase):
    def test_scope_file_reuses_only_matching_discovery(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            scope = root / 'scope.json'
            evidence = root / 'nmap.xml'
            scope.write_text(json.dumps({'schema_version': 1, 'target': 'fixture.example',
                                         'address': '192.0.2.1', 'tcp_ports': [2222],
                                         'expected_tcp_ports': []}))
            command = ['bash', str(SCAN), '@' + str(scope), '--profile', 'infra',
                       '--infra-discovery', str(evidence)]
            for port, expected in ((2222, 0), (2223, 2)):
                evidence.write_text(f'<nmaprun scanner="nmap"><host>'
                                    f'<address addr="192.0.2.1" addrtype="ipv4"/><ports>'
                                    f'<port protocol="tcp" portid="{port}"><state state="open"/></port>'
                                    f'</ports></host><runstats><finished exit="success"/></runstats></nmaprun>')
                run = subprocess.run(command, capture_output=True, text=True, timeout=10)
                self.assertEqual(run.returncode, expected, run.stderr)
                if expected == 0:
                    output = Path(run.stdout.split('Infrastructure assessment: ')[-1].strip())
                    report = json.loads((output / 'infrastructure.json').read_text())
                    self.assertEqual(report['discovery_source'], 'IMPORTED')
                    self.assertEqual(report['network_exposure'][0]['classification'], 'UNEXPECTED')

    def test_scope_errors_before_network_execution(self):
        cases = [
            ('example.org', ['--infra-ports', '22'], 'explicitly authorized'),
            ('127.0.0.1', ['--infra-ports', '22', '--infra-address', '127.0.0.2'], 'must match'),
            ('::1', ['--infra-ports', '22', '--ssh-audit-endpoint', '[::1]:2222'], 'authorized TCP scope'),
            ('::1', ['--infra-ports', '22', '--infra-expected-ports', '23'], 'expected TCP ports'),
            ('::1', ['--infra-ports', '22', '--infra-testssl', '23:ldap'], 'authorized TCP ports'),
            ('127.0.0.1', ['--infra-ports', '22,zero'], 'individual TCP ports'),
        ]
        for target, options, error in cases:
            with self.subTest(target=target, options=options):
                run = subprocess.run(['bash', str(SCAN), target, '--profile', 'infra', *options],
                                     capture_output=True, text=True, timeout=5)
                self.assertEqual(run.returncode, 2, run.stderr)
                self.assertIn(error.lower(), run.stderr.lower())

    @unittest.skipUnless(os.getenv('WEBSCANNER_LOOPBACK_SSH_TEST') == '1', 'requires isolated loopback')
    def test_loopback_exposure_and_reports(self):
        cases = [
            (socket.AF_INET, '127.0.0.1', 'fixture.example', ['--infra-address', '127.0.0.1']),
            (socket.AF_INET6, '::1', '::1', []),
        ]
        for family, address, target, scope in cases:
            with self.subTest(address=address), socket.socket(family) as listener:
                listener.bind((address, 0))
                listener.listen()
                port = listener.getsockname()[1]
                run = subprocess.run(
                    ['bash', str(SCAN), target, '--profile', 'infra', '--infra-ports', str(port),
                     '--infra-expected-ports', 'none', *scope],
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                directory = Path(run.stdout.split('Infrastructure assessment: ')[-1].strip())
                report = json.loads((directory / 'infrastructure.json').read_text())
                self.assertEqual(report['address'], address)
                self.assertEqual(report['authorized_tcp_ports'], [port])
                self.assertEqual(report['network_exposure'][0]['classification'], 'UNEXPECTED')
                self.assertIn('UNEXPECTED', (directory / 'report.html').read_text())
                self.assertIn('UNEXPECTED', (directory / 'report.dokuwiki.txt').read_text())
                self.assertEqual(json.loads((directory / 'findings.json').read_text())['findings'], [])

    @unittest.skipUnless(os.getenv('WEBSCANNER_LOOPBACK_SSH_TEST') == '1', 'requires isolated loopback')
    def test_direct_tls_on_a_non_http_port(self):
        import ssl
        import threading

        with TemporaryDirectory() as tmp, socket.socket() as listener:
            cert = Path(tmp) / 'cert.pem'
            key = Path(tmp) / 'key.pem'
            subprocess.run(['openssl', 'req', '-config', '/dev/null', '-x509', '-newkey', 'rsa:2048',
                            '-nodes', '-subj', '/CN=fixture.example', '-days', '1',
                            '-addext', 'subjectAltName=DNS:fixture.example,IP:127.0.0.1',
                            '-keyout', str(key), '-out', str(cert)],
                           check=True, capture_output=True, timeout=8)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            listener.settimeout(0.1)
            port = str(listener.getsockname()[1])
            done = threading.Event()

            def serve():
                while not done.is_set():
                    try:
                        connection, _ = listener.accept()
                    except TimeoutError:
                        continue
                    with connection:
                        connection.settimeout(1)
                        try:
                            context.wrap_socket(connection, server_side=True).close()
                        except OSError:
                            pass

            worker = threading.Thread(target=serve, daemon=True)
            worker.start()
            try:
                result = subprocess.run(['bash', str(SCAN), '127.0.0.1', '--profile', 'infra',
                                         '--infra-ports', port, '--infra-tls-ports', port],
                                        capture_output=True, text=True, timeout=15)
                verified = subprocess.run(['bash', str(SCAN), '127.0.0.1', '--profile', 'infra',
                                           '--infra-ports', port, '--infra-tls-ports', port,
                                           '--infra-verify-tls'],
                                          capture_output=True, text=True, timeout=15)
                trusted_env = {**os.environ, 'SSL_CERT_FILE': str(cert)}
                for identity in ('127.0.0.1', 'fixture.example', 'wrong.example'):
                    pin = [] if identity == '127.0.0.1' else ['--infra-address', '127.0.0.1']
                    trusted = subprocess.run(
                        ['bash', str(SCAN), identity, '--profile', 'infra', *pin,
                         '--infra-ports', port, '--infra-tls-ports', port, '--infra-verify-tls'],
                        env=trusted_env, capture_output=True, text=True, timeout=15,
                    )
                    self.assertEqual(trusted.returncode, 0, trusted.stdout + trusted.stderr)
                    trusted_out = Path(trusted.stdout.split('Infrastructure assessment: ')[-1].strip())
                    trust = json.loads((trusted_out / 'infrastructure.json').read_text())['tls'][0]
                    self.assertEqual(trust['certificate_validation'],
                                     'REJECTED' if identity == 'wrong.example' else 'VERIFIED', trust)
                if os.getenv('WEBSCANNER_LOOPBACK_TESTSSL_TEST') == '1':
                    expanded = subprocess.run(
                        ['bash', str(SCAN), '127.0.0.1', '--profile', 'infra', '--infra-ports', port,
                         '--infra-testssl', f'{port}:direct', '--infra-stage-timeout', '75',
                         '--infra-timeout', '85'],
                        capture_output=True, text=True, timeout=90,
                    )
                    expanded_out = Path(expanded.stdout.split('Infrastructure assessment: ')[-1].strip())
                    report = json.loads((expanded_out / 'infrastructure.json').read_text())
                    details = (expanded_out / f'testssl-{port}_console.txt').read_text()
                    assessment = report['testssl'][0]
                    self.assertIn(assessment['status'], {'COMPLETED', 'PARTIAL'}, str(assessment) + details[-1500:])
                    self.assertEqual(expanded.returncode, int(assessment['status'] == 'PARTIAL'), details)
                    self.assertEqual(assessment['coverage']['protocols'], 'REPORTED', details)
                    self.assertIn(assessment['coverage']['cipher_suites'], {'REPORTED', 'PARTIAL'}, details)
                    self.assertEqual(assessment['coverage']['certificate_chain'], 'REPORTED', details)
            finally:
                done.set()
                worker.join(2)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            output = Path(result.stdout.split('Infrastructure assessment: ')[-1].strip())
            report = json.loads((output / 'infrastructure.json').read_text())
            self.assertEqual(report['tls'][0]['status'], 'OBSERVED')
            self.assertTrue(report['tls'][0]['version'].startswith('TLS'))
            self.assertEqual(len(report['tls'][0]['certificate_sha256']), 64)
            self.assertIn('ISO/IEC 27001:2022 A.8.24', report['control_mapping'])
            self.assertEqual(verified.returncode, 0, verified.stderr)
            verified_out = Path(verified.stdout.split('Infrastructure assessment: ')[-1].strip())
            findings = json.loads((verified_out / 'findings.json').read_text())['findings']
            self.assertEqual(findings[0]['template'], 'tls-certificate-rejected')

    @unittest.skipUnless(os.getenv('WEBSCANNER_LOOPBACK_SSH_TEST') == '1', 'requires isolated loopback')
    def test_smtp_starttls_with_local_server(self):
        import ssl
        import threading

        with TemporaryDirectory() as tmp, socket.socket() as listener:
            cert, key = Path(tmp) / 'cert.pem', Path(tmp) / 'key.pem'
            subprocess.run(['openssl', 'req', '-config', '/dev/null', '-x509', '-newkey', 'rsa:2048',
                            '-nodes', '-subj', '/CN=fixture.example', '-days', '1',
                            '-keyout', str(key), '-out', str(cert)],
                           check=True, capture_output=True, timeout=8)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            listener.settimeout(8)
            port = str(listener.getsockname()[1])
            observed = []

            def serve():
                for _ in range(2):
                    with listener.accept()[0] as connection, connection.makefile('rb') as stream:
                        connection.settimeout(5)
                        connection.sendall(b'220 fixture.example SMTP\r\n')
                        observed.append(stream.readline())
                        connection.sendall(b'250-fixture.example\r\n250 STARTTLS\r\n')
                        observed.append(stream.readline())
                        connection.sendall(b'220 Begin TLS\r\n')
                        try:
                            context.wrap_socket(connection, server_side=True).close()
                        except ssl.SSLError:
                            pass

            worker = threading.Thread(target=serve, daemon=True)
            worker.start()
            evidence = Path(tmp) / 'nmap.xml'
            evidence.write_text(f'<nmaprun scanner="nmap"><host><address addr="127.0.0.1" '
                                f'addrtype="ipv4"/><ports><port protocol="tcp" portid="{port}">'
                                f'<state state="open"/></port></ports></host>'
                                f'<runstats><finished exit="success"/></runstats></nmaprun>')
            scope = Path(tmp) / 'scope.json'
            scope.write_text(json.dumps({'schema_version': 1, 'target': '127.0.0.1',
                                         'tcp_ports': [int(port)], 'smtp_starttls_ports': [int(port)]}))
            run = subprocess.run(['bash', str(SCAN), '@' + str(scope), '--profile', 'infra',
                                  '--infra-discovery', str(evidence)],
                                 capture_output=True, text=True, timeout=12)
            verifier = SCAN.parent / 'reporting' / 'infra_tls.py'
            strict = subprocess.run(['python3', str(verifier), '127.0.0.1', port, '5',
                                     '--mode', 'smtp', '--verify'],
                                    capture_output=True, text=True, timeout=7)
            worker.join(8)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertEqual(observed[:2], [b'ehlo [127.0.0.1]\r\n', b'STARTTLS\r\n'])
            self.assertTrue(observed[2].lower().startswith(b'ehlo '), observed)
            self.assertEqual(observed[3].upper(), b'STARTTLS\r\n')
            self.assertEqual(strict.returncode, 0, strict.stdout + strict.stderr)
            self.assertEqual(json.loads(strict.stdout)['certificate_validation'], 'REJECTED')
            output = Path(run.stdout.split('Infrastructure assessment: ')[-1].strip())
            report = json.loads((output / 'infrastructure.json').read_text())
            self.assertEqual(report['tls'][0]['mode'], 'smtp-starttls')
            self.assertEqual(report['tls'][0]['status'], 'OBSERVED')
