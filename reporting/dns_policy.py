"""Collect DNS policy records for one explicitly supplied domain."""
import argparse
import hashlib
import ipaddress
import json
import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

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


def target_domain(target):
    if '\\' in target or any(character.isspace() or ord(character) < 32 for character in target):
        raise ValueError('Target contains ambiguous URL characters')
    parsed = urlsplit(target)
    if parsed.scheme not in {'http', 'https'} or not parsed.hostname or parsed.username is not None:
        raise ValueError('Expected an HTTP(S) target without user information')
    return domain_name(parsed.hostname)


def load_policy(path, target):
    try:
        report = json.loads(path.read_text(encoding='utf-8'))
        domain = target_domain(target)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, argparse.ArgumentTypeError):
        return {'status': 'INVALID', 'findings': []}
    if (
        not isinstance(report, dict) or report.get('domain') != domain
        or report.get('schema_version') != 1 or report.get('status') not in ('COMPLETED', 'PARTIAL')
        or not isinstance(report.get('queries'), list)
        or any(not isinstance(item, dict) for item in report['queries'])
    ):
        return {'status': 'INVALID', 'findings': []}
    return {'status': report['status'], 'findings': policy_findings(domain, report['queries'])}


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
            if len(fields) == 5 and fields[0].lower() == name and fields[2] == 'IN':
                if fields[3] == record_type:
                    result['records'].append(fields[4])
                elif fields[3] == 'CNAME':
                    result['alias'] = fields[4]
    return result


def policy_findings(domain, queries):
    rules = (
        (domain + '.', r'v=spf1(?: |$)', 'spf-multiple', 'Meerdere SPF-records'),
        ('_dmarc.' + domain + '.', r'v[ \t]*=[ \t]*DMARC1[ \t]*(?:;|$)',
         'dmarc-multiple', 'Meerdere DMARC-records'),
    )
    findings = []
    for owner, prefix, rule, title in rules:
        for query_result in queries:
            if (query_result.get('name'), query_result.get('type'), query_result.get('status')) != (owner, 'TXT', 'NOERROR'):
                continue
            records = query_result.get('records', [])
            if not isinstance(records, list):
                continue
            matches = set()
            for record in records:
                if isinstance(record, str) and re.fullmatch(r'"[^"\\]*"(?: +"[^"\\]*")*', record):
                    chunks = re.findall(r'"([^"]*)"', record)
                    value = ''.join(chunks)
                    if re.match(prefix, value, flags=re.IGNORECASE if rule == 'spf-multiple' else 0):
                        matches.add(value)
            if len(matches) > 1:
                findings.append({
                    'id': hashlib.sha256(f'dns-policy|{rule}|{owner}'.encode()).hexdigest()[:16],
                    'scanner': 'dns-policy', 'title': title, 'severity': 'medium',
                    'target': owner, 'template': rule, 'evidence': sorted(matches),
                })
            break
    return findings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('domain')
    parser.add_argument('--target-url', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    try:
        domain = target_domain(args.domain) if args.target_url else domain_name(args.domain)
    except (ValueError, argparse.ArgumentTypeError) as exc:
        parser.error(str(exc))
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
    document = json.dumps({'schema_version': 1, 'domain': domain,
                           'status': 'COMPLETED' if complete else 'PARTIAL',
                           'queries': results, 'findings': policy_findings(domain, results)}, indent=2)
    if args.output is None:
        print(document)
    else:
        args.output.write_text(document + '\n', encoding='utf-8')
        print('DNS policy: ' + ('COMPLETED' if complete else 'PARTIAL'))
    return 0 if complete else 1


if __name__ == '__main__':
    raise SystemExit(main())
