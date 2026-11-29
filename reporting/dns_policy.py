"""Collect DNS policy records for one explicitly supplied domain."""
import argparse
import ipaddress
import json
import re
import subprocess

LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', re.ASCII)
RESPONSE_STATUS = re.compile(r'^;; ->>HEADER<<- .*status: ([A-Z0-9]+),', re.MULTILINE)


def domain_name(value):
    name = value.removesuffix('.').lower()
    try:
        ipaddress.ip_address(name)
    except ValueError:
        if len(name) <= 253 and '.' in name and all(LABEL.fullmatch(label) for label in name.split('.')):
            return name
    raise argparse.ArgumentTypeError('Use one fully qualified ASCII domain name')


def query(name, record_type):
    result = {'name': name, 'type': record_type, 'status': 'ERROR', 'records': []}
    try:
        response = subprocess.run(
            ['dig', '-r', '+time=2', '+tries=1', '+noall', '+comments', '+answer',
             '-q', name, '-t', record_type],
            capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=4,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        result['detail'] = str(exc)
        return result
    status = RESPONSE_STATUS.search(response.stdout)
    if response.returncode or not status:
        result['detail'] = (response.stderr or response.stdout).strip()[:512]
        return result
    result['status'] = status[1]
    if status[1] == 'NOERROR':
        for line in response.stdout.splitlines():
            fields = line.split(maxsplit=4)
            if len(fields) == 5 and fields[0].lower() == name and fields[2:4] == ['IN', record_type]:
                result['records'].append(fields[4])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('domain', type=domain_name)
    args = parser.parse_args()
    domain = args.domain
    queries = [
        (domain + '.', 'CAA'),
        (domain + '.', 'TXT'),
        ('_dmarc.' + domain + '.', 'TXT'),
        ('_mta-sts.' + domain + '.', 'TXT'),
        ('_smtp._tls.' + domain + '.', 'TXT'),
    ]
    if any(len(name) > 254 for name, _ in queries):
        parser.error('Domain is too long for the mail policy record names')
    results = [query(name, kind) for name, kind in queries]
    complete = all(item['status'] in {'NOERROR', 'NXDOMAIN'} for item in results)
    print(json.dumps({'schema_version': 1, 'domain': domain,
                      'status': 'COMPLETED' if complete else 'PARTIAL',
                      'queries': results}, indent=2))
    return 0 if complete else 1


if __name__ == '__main__':
    raise SystemExit(main())
