"""Run testssl's TLS configuration checks for one pinned TCP endpoint."""
import hashlib
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import shutil

MODES = {'direct', 'smtp', 'imap', 'pop3', 'ftp', 'ldap'}
CHECKS = {
    'SSLv2': ('protocols', 'tls-sslv2'),
    'SSLv3': ('protocols', 'tls-sslv3'),
    'TLS1': ('protocols', 'tls-1.0'),
    'TLS1_1': ('protocols', 'tls-1.1'),
    'TLS1_2': ('protocols', None),
    'TLS1_3': ('protocols', None),
    'FS': ('forward_secrecy', 'tls-forward-secrecy'),
    'FS_TLS12_sig_algs': ('signature_algorithms', 'tls-1.2-signature-algorithms'),
    'FS_TLS13_sig_algs': ('signature_algorithms', 'tls-1.3-signature-algorithms'),
    'cert_chain_of_trust': ('certificate_chain', 'tls-certificate-chain'),
    'cert_trust': ('certificate_identity', 'tls-certificate-identity'),
    'cert_expirationStatus': ('certificate_validity', 'tls-certificate-validity'),
    'cert_notAfter': ('certificate_validity', 'tls-certificate-validity'),
    'cert_notBefore': ('certificate_validity', 'tls-certificate-validity'),
    'cert_signatureAlgorithm': ('signature_algorithms', 'tls-certificate-signature'),
    'cert_keySize': ('key_lengths', 'tls-certificate-key-size'),
}
COVERAGE = sorted({category for category, _ in CHECKS.values()} | {'cipher_suites'})
DUPLICATE_CERTIFICATE_CATEGORY = {
    9: 'certificate_validity', 10: 'certificate_validity',
    18: 'certificate_chain', 19: 'certificate_chain', 20: 'certificate_chain', 21: 'certificate_chain',
    62: 'certificate_identity', 64: 'certificate_identity',
}
OPENSSL_GUARD = r'''#!/bin/bash
if [[ ${1:-} == ocsp ]]; then
    for option in "$@"; do
        case "$option" in
            -url|-host|-port|-url=*|-host=*|-port=*) exit 1 ;;
        esac
    done
fi
if [[ ${1:-} != s_client ]]; then
    exec "$SCOPED_OPENSSL" "$@"
fi
destination=
previous=
for option in "$@"; do
    if [[ $previous == -connect ]]; then
        destination=$option
    fi
    case "$option" in
        -quic|-proxy|-unix|-host|-port|-crl_download|-connect=*|-proxy=*|-unix=*)
            echo "unknown option $option" >&2
            exit 1 ;;
    esac
    previous=$option
done
if [[ -z $destination ]]; then
    if (( $# == 1 )); then
        echo "Connection refused" >&2
        exit 1
    fi
    exec "$SCOPED_OPENSSL" "$@" -help
fi
if [[ $destination != "$SCOPED_DESTINATION" ]]; then
    echo "OpenSSL connection is outside the authorized TCP endpoint" >&2
    exit 1
fi
exec "$SCOPED_OPENSSL" "$@"
'''


def service_option(value):
    port, separator, mode = value.partition(':')
    if not separator or not re.fullmatch(r'[0-9]{1,5}', port) or not 1 <= int(port) <= 65535 or mode not in MODES:
        raise ValueError('TLS service must use PORT:direct|smtp|imap|pop3|ftp|ldap')
    return int(port), mode


def invocation(out, address, host, port, mode):
    literal = f'[{address}]' if address.version == 6 else str(address)
    destination = f'{literal}:{port}'
    primary, alternate = out / 'openssl-tcp', out / 'openssl-tcp-alt'
    for wrapper in (primary, alternate):
        wrapper.write_text(OPENSSL_GUARD, encoding='utf-8')
        wrapper.chmod(0o700)
    command = [
        'env', '-i', f'PATH={os.defpath}:/usr/local/bin', f'HOME={out}', f'TMPDIR={out}',
        'LC_ALL=C', 'PHONE_OUT=false', 'OFFENSIVE=false', f'OPENSSL2={alternate}',
        f'SCOPED_OPENSSL={shutil.which("openssl") or "/usr/bin/openssl"}',
        f'SCOPED_DESTINATION={destination}',
        shutil.which('testssl.sh') or 'testssl.sh', '--openssl', str(primary),
        '--ip', literal, '--nodns', 'none', '--warnings', 'batch', '--openssl-timeout', '3',
        '--protocols', '--cipher-per-proto', '--wide', '--forward-secrecy', '--server_defaults',
        '--jsonfile', str(out / f'testssl-{port}.json'),
    ]
    if mode != 'direct':
        command.extend(('--starttls', mode))
    command.append(f'{host}:{port}')
    return command


def parse(path, address, port, target, direct_verify_code=None):
    coverage = dict.fromkeys(COVERAGE, 'NOT_REPORTED')
    rows = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(rows, list):
        raise ValueError('Expected flat testssl JSON')
    findings = {}
    observations = {category: {} for category in COVERAGE}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError('Malformed testssl check')
        check = row.get('id')
        detail = row.get('finding')
        if not isinstance(check, str) or not isinstance(detail, str):
            raise ValueError('Malformed testssl check')
        base = re.sub(r' [#<].*$', '', check)
        category, rule = CHECKS.get(base, (None, None))
        if check.startswith(('cipher-', 'cipher_', 'supportedciphers_')):
            category = 'cipher_suites'
            if check.startswith('cipher-'):
                rule = f'tls-{check}'
        if category is None:
            continue
        if str(row.get('port')) != str(port):
            raise ValueError('Testssl check does not match the authorized port')
        tested = str(row.get('ip', '')).rsplit('/', 1)[-1].strip('[]')
        if ip_address(tested) != ip_address(address):
            raise ValueError('Testssl check does not match the authorized IP')
        if re.search(r'not tested|cannot test|unable to test', detail, re.IGNORECASE):
            if coverage[category] == 'NOT_REPORTED':
                coverage[category] = 'NOT_TESTED'
            elif coverage[category] == 'REPORTED':
                coverage[category] = 'PARTIAL'
            continue
        coverage[category] = 'PARTIAL' if coverage[category] in {'NOT_TESTED', 'PARTIAL'} else 'REPORTED'
        severity = str(row.get('severity', '')).lower()
        observations[category][(check, detail)] = {
            'check': check, 'detail': detail, 'severity': severity,
        }
        if rule is None or severity not in {'low', 'medium', 'high', 'critical'}:
            continue
        if category == DUPLICATE_CERTIFICATE_CATEGORY.get(direct_verify_code):
            continue
        if category == 'protocols' and not re.match(r'^offered\b', detail, re.IGNORECASE):
            continue
        if rule not in findings:
            findings[rule] = {
                'id': hashlib.sha256(f'{rule}|{target}'.encode()).hexdigest()[:16],
                'scanner': 'testssl.sh', 'target': target, 'severity': severity,
                'template': rule, 'title': rule.replace('-', ' '),
                'evidence': [],
            }
        if detail not in findings[rule]['evidence']:
            findings[rule]['evidence'].append(detail)
        levels = ('low', 'medium', 'high', 'critical')
        if levels.index(severity) > levels.index(findings[rule]['severity']):
            findings[rule]['severity'] = severity
    return coverage, list(findings.values()), {
        category: list(values.values()) for category, values in observations.items() if values
    }
