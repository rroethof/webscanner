"""Run the infrastructure profile within an explicitly authorized TCP scope."""
import argparse
from datetime import datetime, timezone
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time

from dns_policy import domain_name
from inventory import load_inventory
from infra_testssl import COVERAGE, invocation, parse as parse_testssl, service_option
from ssh_crypto import endpoint

MODULES = Path(__file__).resolve().parent


def ports(value):
    if value == 'none':
        return []
    parts = value.split(',')
    if len(parts) > 128 or any(not re.fullmatch(r'[0-9]{1,5}', part) for part in parts):
        raise argparse.ArgumentTypeError('Use up to 128 individual TCP ports')
    result = sorted({int(part) for part in parts})
    if not all(1 <= port <= 65535 for port in result):
        raise argparse.ArgumentTypeError('TCP ports must be between 1 and 65535')
    return result


def apply_scope(args):
    if not args.target.startswith('@'):
        return
    path = Path(args.target[1:])
    with path.open('rb') as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError('Scope file exceeds 64 KiB')
    scope = json.loads(data)
    fields = {'schema_version', 'target', 'address', 'tcp_ports', 'expected_tcp_ports',
              'ssh_port', 'tls_ports', 'smtp_starttls_ports', 'verify_tls',
              'dns_policy', 'mail_policy', 'dkim_selectors', 'testssl'}
    if not isinstance(scope, dict) or scope.get('schema_version') != 1 or scope.keys() - fields:
        raise ValueError('Expected an infrastructure scope file with schema_version 1')
    if (args.infra_address or args.infra_ports is not None or args.infra_expected_ports is not None
            or args.infra_tls_ports or args.infra_smtp_ports or args.ssh_audit_endpoint or args.infra_testssl
            or args.with_dns_policy or args.with_mail_policy or args.dkim_selector or args.infra_verify_tls):
        raise ValueError('Specify scope in the file or on the command line')
    args.target = scope['target']
    args.infra_address = scope.get('address')
    if not isinstance(args.target, str) or (
        args.infra_address is not None and not isinstance(args.infra_address, str)
    ):
        raise ValueError('Scope target and address must be strings')
    for field, attribute in (('tcp_ports', 'infra_ports'), ('expected_tcp_ports', 'infra_expected_ports'),
                             ('tls_ports', 'infra_tls_ports'), ('smtp_starttls_ports', 'infra_smtp_ports')):
        if field not in scope:
            continue
        values = scope[field]
        if not isinstance(values, list) or any(type(port) is not int for port in values):
            raise ValueError(f'{field} must be a list of integer TCP ports')
        setattr(args, attribute, ports(','.join(map(str, values)) if values else 'none'))
    for field, attribute in (('dns_policy', 'with_dns_policy'), ('mail_policy', 'with_mail_policy'),
                             ('verify_tls', 'infra_verify_tls')):
        if field in scope:
            if type(scope[field]) is not bool:
                raise ValueError(f'{field} must be true or false')
            setattr(args, attribute, scope[field])
    requested = scope.get('testssl', {})
    if not isinstance(requested, dict) or any(not isinstance(mode, str) for mode in requested.values()):
        raise ValueError('testssl must map TCP ports to TLS service modes')
    args.infra_testssl = [f'{port}:{mode}' for port, mode in requested.items()]
    selectors = scope.get('dkim_selectors', [])
    if not isinstance(selectors, list) or any(not isinstance(value, str) for value in selectors):
        raise ValueError('dkim_selectors must be a list of strings')
    args.dkim_selector = selectors
    if 'ssh_port' in scope and not args.skip_ssh_audit:
        port = scope['ssh_port']
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError('ssh_port must be an integer TCP port')
        _, address = authorized_address(args.target, args.infra_address)
        args.ssh_audit_endpoint = address, port
    if args.skip_dns:
        args.with_dns_policy = args.with_mail_policy = False
        args.dkim_selector = []


def authorized_address(target, pin):
    if '%' in target or (pin is not None and '%' in pin):
        raise ValueError('IPv6 zone identifiers are unsupported')
    try:
        literal = ip_address(target)
    except ValueError:
        domain = domain_name(target)
        if pin is None:
            raise ValueError('An FQDN requires an explicitly authorized --infra-address')
        return domain, ip_address(pin)
    if pin is not None and ip_address(pin) != literal:
        raise ValueError('--infra-address must match the numeric target')
    return None, literal


def limit(value):
    number = int(value)
    if not 1 <= number <= 600:
        raise argparse.ArgumentTypeError('Expected seconds or rate between 1 and 600')
    return number


def event(out, scanner, state, **fields):
    with (out / 'events.jsonl').open('a', encoding='utf-8') as stream:
        stream.write(json.dumps({'scanner': scanner, 'event': state,
                                 'timestamp': datetime.now(timezone.utc).isoformat(), **fields}) + '\n')


def stage(out, name, command, deadline, budget, partial_code=None):
    start = time.monotonic()
    if start >= deadline:
        event(out, name, 'skipped', reason='Scan deadline exceeded')
        return 124
    event(out, name, 'started')
    with (out / f'{name}_console.txt').open('wb') as log:
        try:
            with subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, start_new_session=True) as process:
                try:
                    code = process.wait(timeout=min(budget, deadline - start))
                except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
                    if isinstance(exc, KeyboardInterrupt):
                        raise
                    code = 124
        except OSError as exc:
            log.write(str(exc).encode())
            code = 127
    with (out / 'scanner-exitcodes.tsv').open('a', encoding='utf-8') as stream:
        stream.write(f'{name}\t{code if code >= 0 else 128 - code}\n')
    state = 'completed' if not code else 'partial' if code == partial_code else 'failed'
    event(out, name, state, exit_code=code, duration_seconds=round(time.monotonic() - start, 3))
    return code


def exposure(inventory, address, allowed, expected):
    known = set(expected) if expected is not None else None
    return [
        {'port': service['port'], 'protocol': 'tcp', 'service': service['name'],
         'classification': ('UNCLASSIFIED' if known is None else
                            'EXPECTED' if service['port'] in known else 'UNEXPECTED')}
        for asset in inventory['assets'] if asset['address'] == str(address)
        for service in asset['services']
        if service['protocol'] == 'tcp' and service['state'] == 'open' and service['port'] in allowed
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target')
    parser.add_argument('--infra-address')
    parser.add_argument('--infra-ports', type=ports)
    parser.add_argument('--infra-expected-ports', type=ports)
    parser.add_argument('--infra-tls-ports', type=ports, default=[])
    parser.add_argument('--infra-smtp-ports', type=ports, default=[])
    parser.add_argument('--infra-testssl', action='append', default=[])
    parser.add_argument('--infra-skip-testssl', action='store_true')
    parser.add_argument('--infra-verify-tls', action='store_true')
    parser.add_argument('--infra-discovery', type=Path)
    parser.add_argument('--skip-ssh-audit', action='store_true')
    parser.add_argument('--skip-dns', action='store_true')
    parser.add_argument('--infra-timeout', type=limit, default=90)
    parser.add_argument('--infra-rate', type=limit, default=10)
    parser.add_argument('--infra-stage-timeout', type=limit, default=30)
    parser.add_argument('--ssh-audit-endpoint', type=endpoint)
    parser.add_argument('--ssh-audit-timeout', type=limit, default=15)
    parser.add_argument('--with-dns-policy', action='store_true')
    parser.add_argument('--with-mail-policy', action='store_true')
    parser.add_argument('--dkim-selector', action='append', default=[])
    parser.add_argument('--mail-policy-timeout', type=limit, default=30)
    parser.add_argument('--version', default='1.2.0-dev')
    parser.add_argument('-o', dest='output')
    args = parser.parse_args()
    try:
        apply_scope(args)
        domain, address = authorized_address(args.target, args.infra_address)
        requested = [service_option(value) for value in args.infra_testssl]
        testssl_services = dict(requested)
        if len(testssl_services) != len(requested) or not set(testssl_services) <= set(args.infra_ports or []):
            raise ValueError('Testssl requires distinct authorized TCP ports')
        if args.infra_skip_testssl:
            testssl_services.clear()
        if any(testssl_services.get(port, 'direct') != 'direct' for port in args.infra_tls_ports) or any(
            testssl_services.get(port, 'smtp') != 'smtp' for port in args.infra_smtp_ports
        ):
            raise ValueError('TLS checks on the same port must use the same service mode')
        if not args.infra_ports:
            raise ValueError('Explicitly authorize at least one TCP port')
        if args.infra_expected_ports is not None and not set(args.infra_expected_ports) <= set(args.infra_ports):
            raise ValueError('Expected TCP ports must be within the authorized ports')
        if set(args.infra_tls_ports) & set(args.infra_smtp_ports):
            raise ValueError('Choose direct TLS or SMTP STARTTLS for each port')
        if not set(args.infra_tls_ports + args.infra_smtp_ports) <= set(args.infra_ports):
            raise ValueError('TLS ports must be within the authorized TCP scope')
        if args.ssh_audit_endpoint is not None:
            ip, port = args.ssh_audit_endpoint
            if ip != address or port not in args.infra_ports:
                raise ValueError('SSH endpoint must be within the authorized TCP scope')
        if (args.with_dns_policy or args.with_mail_policy) and domain is None:
            raise ValueError('DNS policy requires an explicitly supplied FQDN')
        if len(args.dkim_selector) > 10 or (args.dkim_selector and not args.with_mail_policy):
            raise ValueError('Specify up to ten DKIM selectors with mail policy')
        if args.infra_discovery is not None:
            with args.infra_discovery.open('rb') as source:
                discovery = source.read(16 * 1024 * 1024 + 1)
            if len(discovery) > 16 * 1024 * 1024:
                raise ValueError('Discovery evidence exceeds the Nmap import limit')
        parent = Path(tempfile.gettempdir())
        if args.output:
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', args.output) or '..' in args.output:
                raise ValueError('Use a single safe output directory name')
            parent = Path('/output') / args.output
            parent.mkdir(parents=True, exist_ok=True)
        out = Path(tempfile.mkdtemp(prefix='infra-', dir=parent))
    except (argparse.ArgumentTypeError, KeyError, ValueError, OSError) as exc:
        parser.error(str(exc))

    host = domain or (f'[{address}]' if address.version == 6 else str(address))
    target = 'https://' + host
    ports_arg = ','.join(map(str, args.infra_ports))
    deadline = time.monotonic() + args.infra_timeout
    event(out, 'scan', 'started')
    command = ['nmap', '-n', '-Pn', '-sT', '--max-rate', str(args.infra_rate), '--max-parallelism', '1',
               '--max-retries', '1', '-p', ports_arg, '-oN', str(out / 'nmap.txt'), '-oX', str(out / 'nmap.xml')]
    if address.version == 6:
        command.append('-6')
    if args.ssh_audit_endpoint is not None:
        command.extend(('-sV', '--version-light'))
    if args.infra_discovery is None:
        nmap_code = stage(out, 'nmap', command + [str(address)], deadline, args.infra_stage_timeout)
        inventory = load_inventory(out / 'nmap.xml')
        discovery_source = 'LIVE'
    else:
        imported = out / 'nmap.xml'
        imported.write_bytes(discovery)
        inventory = load_inventory(imported)
        authorized = (
            inventory['status'] == 'IMPORTED'
            and len(inventory['assets']) == 1
            and inventory['assets'][0]['address'] == str(address)
            and all(service['protocol'] == 'tcp' and service['port'] in args.infra_ports
                    for service in inventory['assets'][0]['services'])
        )
        if not authorized:
            imported.unlink()
            parser.error('Discovery evidence must contain one authorized address and only authorized TCP services')
        nmap_code = 0
        discovery_source = 'IMPORTED'
        event(out, 'nmap', 'imported')
    status = nmap_code
    if nmap_code == 0 and inventory['status'] != 'IMPORTED':
        status = 1
    if not nmap_code and args.ssh_audit_endpoint is not None:
        ip, port = args.ssh_audit_endpoint
        value = f'[{ip}]:{port}' if ip.version == 6 else f'{ip}:{port}'
        budget = min(args.ssh_audit_timeout, max(1, int(deadline - time.monotonic()) - 1))
        code = stage(out, 'ssh-audit', [sys.executable, str(MODULES / 'ssh_crypto.py'),
                                      str(out), value, str(budget)], deadline, budget + 1)
        status = status or code
    if args.with_dns_policy or args.with_mail_policy:
        code = stage(out, 'dns-policy', [sys.executable, str(MODULES / 'dns_policy.py'),
                     domain, '--output', str(out / 'dns-policy.json')], deadline, args.infra_stage_timeout, 1)
        status = status or code
    if args.with_mail_policy:
        code = stage(out, 'checkdmarc', [sys.executable, str(MODULES / 'mail_policy.py'),
                     target, str(out), '--', *args.dkim_selector], deadline, args.mail_policy_timeout, 1)
        status = status or code
    network_exposure = exposure(inventory, address, args.infra_ports, args.infra_expected_ports)
    open_ports = {item['port'] for item in network_exposure}
    tls = []
    tls_modes = {port: 'direct' for port in args.infra_tls_ports}
    tls_modes.update({port: 'smtp-starttls' for port in args.infra_smtp_ports})
    if args.infra_verify_tls:
        for port, mode in testssl_services.items():
            tls_modes.setdefault(port, mode)
    for port, mode in sorted(tls_modes.items()):
        if nmap_code or inventory['status'] != 'IMPORTED' or port not in open_ports:
            tls.append({'port': port, 'mode': mode, 'status': 'NOT_APPLICABLE'})
            continue
        command = [sys.executable, str(MODULES / 'infra_tls.py'), str(address), str(port),
                   str(min(5, args.infra_stage_timeout)), '--mode', mode]
        if domain:
            command.extend(('--sni', domain))
        if args.infra_verify_tls:
            command.append('--verify')
        key = f'infra-tls-{port}'
        code = stage(out, key, command, deadline, args.infra_stage_timeout)
        status = status or code
        try:
            observation = json.loads((out / f'{key}_console.txt').read_text(encoding='utf-8'))
        except (OSError, ValueError):
            observation = {'port': port, 'mode': mode, 'status': 'FAILED', 'exit_code': code}
        tls.append(observation)
    extended_tls = []
    certificate_errors = {item['port']: item['verify_code'] for item in tls
                          if item['status'] == 'CERTIFICATE_REJECTED'}
    for port, mode in sorted(testssl_services.items()):
        observation = {'port': port, 'mode': mode, 'status': 'NOT_APPLICABLE',
                       'coverage': dict.fromkeys(COVERAGE, 'NOT_REPORTED'), 'findings': []}
        extended_tls.append(observation)
        if nmap_code or inventory['status'] != 'IMPORTED' or port not in open_ports:
            continue
        key = f'testssl-{port}'
        code = stage(out, key, invocation(out, address, host, port, mode), deadline, args.infra_stage_timeout)
        observation.update(status='PARTIAL' if code else 'COMPLETED', exit_code=code)
        status = status or code
        path = out / f'{key}.json'
        if path.is_file():
            observation['source'] = path.name
        try:
            coverage, findings, measurements = parse_testssl(
                path, str(address), port, f'{target}:{port}',
                direct_verify_code=certificate_errors.get(port),
            )
            observation.update(coverage=coverage, findings=findings, measurements=measurements)
            if not measurements:
                observation['status'] = 'PARTIAL'
                status = status or 1
        except (OSError, ValueError) as exc:
            observation['status'] = 'PARTIAL' if code == 124 else 'FAILED'
            observation['detail'] = str(exc)
            status = status or 1
    report = {
        'schema_version': 1, 'target': target, 'address': str(address), 'authorized_tcp_ports': args.infra_ports,
        'expected_tcp_ports': args.infra_expected_ports, 'network_status': inventory['status'],
        'network_exposure': network_exposure, 'tls': tls, 'testssl': extended_tls, 'discovery_source': discovery_source,
        'control_mapping': ['ISO/IEC 27001:2022 A.8.20', 'ISO/IEC 27001:2022 A.8.21'],
    }
    if (any(item['status'] in {'OBSERVED', 'CERTIFICATE_REJECTED'} for item in tls)
            or any(item.get('measurements') for item in extended_tls)):
        report['control_mapping'].append('ISO/IEC 27001:2022 A.8.24')
    ssh_port = args.ssh_audit_endpoint[1] if args.ssh_audit_endpoint else None
    ssh_summary = out / 'ssh-audit.json'
    ssh_status = json.loads(ssh_summary.read_text(encoding='utf-8'))['status'] if ssh_summary.is_file() else 'NOT_TESTED'
    tls_status = {item['port']: item['status'] for item in tls}
    report['coverage'] = [
        {'port': port, 'discovery': 'OPEN' if port in open_ports else 'OPEN_NOT_OBSERVED',
         'ssh': ssh_status if port == ssh_port else 'NOT_REQUESTED',
         'tls': tls_status.get(port, 'NOT_REQUESTED'),
         'testssl': next((item['status'] for item in extended_tls if item['port'] == port), 'NOT_REQUESTED')}
        for port in args.infra_ports
    ]
    (out / 'infrastructure.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    event(out, 'scan', 'finished', exit_code=status)
    command = [sys.executable, str(MODULES / 'generate.py'), '--out', str(out), '--target', target,
               '--profile', 'infra', '--version', args.version]
    for group in ('fingerprint', 'recon', 'subdomains', 'ports', 'ssl', 'headers', 'nikto', 'cms',
                  'crawl', 'brute', 'arjun', 'xss', 'sqlmap', 'osv', 'nuclei', 'botblocker', 'zap'):
        command.extend(('--skipped', group))
    report_code = subprocess.run(command, check=False).returncode
    print(f'Infrastructure assessment: {out}')
    return 1 if status or report_code else 0


if __name__ == '__main__':
    raise SystemExit(main())
