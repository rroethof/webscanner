"""Run a bounded SSH cryptography assessment for one authorized endpoint."""
import argparse
import hashlib
from ipaddress import ip_address
import json
from pathlib import Path
import subprocess
import time

from inventory import load_inventory

CATEGORIES = ('kex', 'key', 'enc', 'mac')


def endpoint(value):
    host, separator, port = value.rpartition(':')
    if not separator or not port.isascii() or not port.isdecimal():
        raise argparse.ArgumentTypeError('Expected IPv4:port or [IPv6]:port')
    try:
        address = ip_address(host[1:-1] if host.startswith('[') and host.endswith(']') else host)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    if '%' in host or (address.version == 6) != host.startswith('[') or not 1 <= int(port) <= 65535:
        raise argparse.ArgumentTypeError('Expected IPv4:port or [IPv6]:port')
    return address, int(port)


def confirmed(inventory, address, port):
    return inventory['status'] == 'IMPORTED' and any(
        asset['address'] == str(address) and any(
            service['port'] == port and service['protocol'] == 'tcp'
            and service['state'] == 'open' and service['method'] == 'probed'
            and service['name'] == 'ssh' and service['tunnel'] is None
            for service in asset['services']
        )
        for asset in inventory['assets']
    )


def normalize(raw, address, port):
    if not isinstance(raw, dict) or not all(isinstance(raw.get(group), list) for group in CATEGORIES):
        raise ValueError('Expected completed ssh-audit algorithm output')
    target = f'ssh://[{address}]:{port}' if ':' in address else f'ssh://{address}:{port}'
    findings = {}
    for group in CATEGORIES:
        for item in raw[group]:
            if not isinstance(item, dict) or not isinstance(item.get('algorithm'), str) or not isinstance(item.get('notes'), dict):
                raise ValueError('Invalid ssh-audit algorithm entry')
            algorithm = item['algorithm']
            notes = item['notes']
            # Upstream labels unrecognized algorithms as failures. Their strength is unverified.
            failures = notes.get('fail', [])
            warnings = notes.get('warn', [])
            if any(not isinstance(level, list) or any(not isinstance(note, str) for note in level)
                   for level in (failures, warnings)):
                raise ValueError('Invalid ssh-audit algorithm notes')
            failures = [note for note in failures if note != 'using unknown algorithm']
            if failures or warnings:
                identifier = hashlib.sha256(f'ssh-audit|{target}|{group}|{algorithm}'.encode()).hexdigest()[:16]
                findings[identifier] = {
                    'id': identifier, 'scanner': 'ssh-audit', 'target': target,
                    'title': f'SSH {group}: {algorithm}',
                    'severity': 'medium' if failures else 'low',
                    'template': f'ssh-audit-{group}', 'evidence': failures + warnings,
                }
    return list(findings.values())


def run(out, address, port, timeout):
    inventory = load_inventory(out / 'nmap.xml')
    result = {'status': 'NOT_APPLICABLE', 'address': str(address), 'port': port,
              'exit_code': None, 'duration_seconds': 0, 'findings': [],
              'note': 'No matching probed open SSH service in this Nmap inventory'}
    if not confirmed(inventory, address, port):
        return result
    start = time.monotonic()
    try:
        with (out / 'ssh-audit-raw.json').open('wb') as raw:
            process = subprocess.run(
                ['ssh-audit', '-j', '-n', '--skip-rate-test', f'-{address.version}',
                 '-p', str(port), '-t', str(timeout), str(address)],
                stdout=raw, timeout=timeout, check=False,
            )
        result['exit_code'] = process.returncode
        if process.returncode not in {0, 2, 3}:
            raise ValueError(f'ssh-audit exited with code {process.returncode}')
        raw = json.loads((out / 'ssh-audit-raw.json').read_text(encoding='utf-8'))
        result['findings'] = normalize(raw, str(address), port)
        result.update(status='COMPLETED', note='SSH protocol and cryptography assessment finished')
    except subprocess.TimeoutExpired:
        result.update(status='FAILED', exit_code=124, note='SSH assessment reached its time limit')
    except (OSError, ValueError) as exc:
        result.update(status='FAILED', note=str(exc))
    result['duration_seconds'] = round(time.monotonic() - start, 3)
    return result


def read_result(out, fallback=False):
    try:
        result = json.loads((out / 'ssh-audit.json').read_text(encoding='utf-8'))
        if not isinstance(result, dict) or result.get('status') not in {'COMPLETED', 'FAILED', 'NOT_APPLICABLE'}:
            raise ValueError('Invalid SSH audit summary')
        if result['status'] == 'COMPLETED':
            address = str(ip_address(result['address']))
            port = result['port']
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError('Invalid SSH port')
            raw = json.loads((out / 'ssh-audit-raw.json').read_text(encoding='utf-8'))
            result['findings'] = normalize(raw, address, port)
        else:
            result['findings'] = []
        return result
    except FileNotFoundError:
        if fallback or (out / 'ssh-audit.json').exists():
            return {'status': 'FAILED', 'note': 'SSH audit evidence was not produced', 'findings': []}
        return None
    except (OSError, ValueError, KeyError, TypeError):
        return {'status': 'FAILED', 'note': 'SSH audit evidence is unreadable or invalid', 'findings': []}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out', type=Path)
    parser.add_argument('endpoint', type=endpoint)
    parser.add_argument('timeout', type=int, choices=range(1, 121), metavar='1–120')
    args = parser.parse_args()
    result = run(args.out, *args.endpoint, args.timeout)
    (args.out / 'ssh-audit.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(result['note'])
    return 1 if result['status'] == 'FAILED' else 0


if __name__ == '__main__':
    raise SystemExit(main())
