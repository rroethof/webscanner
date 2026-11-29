"""Analyze bounded, same-origin HTTP metadata with ZAP Automation Framework."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import urlsplit, urlunsplit

from retirejs import origin

PLAN = Path(__file__).with_name('zap-passive-plan.json')
MAX_ARCHIVE = 16 * 1024 * 1024
HEADERS = {'content-type', 'content-security-policy', 'content-security-policy-report-only',
           'strict-transport-security', 'x-content-type-options', 'x-frame-options',
           'permissions-policy', 'referrer-policy', 'cache-control', 'access-control-allow-origin'}
RISK = {'0': 'info', '1': 'low', '2': 'medium', '3': 'high'}


def clean_url(url):
    parsed = urlsplit(url)
    hostname = f'[{parsed.hostname}]' if ':' in parsed.hostname else parsed.hostname
    port = parsed.port
    default = 443 if parsed.scheme == 'https' else 80
    return urlunsplit((parsed.scheme, hostname + (f':{port}' if port and port != default else ''),
                       parsed.path or '/', '', ''))


def filtered_headers(headers):
    return [
        {'name': item['name'], 'value': item['value']}
        for item in headers if isinstance(item, dict)
        and isinstance(item.get('name'), str) and item['name'].lower() in HEADERS
        and isinstance(item.get('value'), str) and len(item['value']) <= 8192
        and not re.search(r'[\r\n\0]', item['value'])
    ]


def entry(url, method, status, headers):
    return {
        'startedDateTime': '2020-01-01T00:00:00.000Z', 'time': 0,
        'request': {'method': method, 'url': clean_url(url), 'httpVersion': 'HTTP/1.1',
                    'cookies': [], 'headers': [], 'queryString': [], 'headersSize': -1, 'bodySize': 0},
        'response': {'status': status, 'statusText': '', 'httpVersion': 'HTTP/1.1', 'cookies': [],
                     'headers': filtered_headers(headers), 'content': {'size': 0, 'mimeType': ''},
                     'redirectURL': '', 'headersSize': -1, 'bodySize': 0},
        'cache': {}, 'timings': {'send': 0, 'wait': 0, 'receive': 0},
    }


def load_entries(path, expected, limit):
    with path.open('rb') as stream:
        data = stream.read(MAX_ARCHIVE + 1)
    if len(data) > MAX_ARCHIVE:
        raise ValueError('HAR exceeds 16 MiB')
    source = json.loads(data)['log']['entries']
    if not isinstance(source, list):
        raise ValueError('Expected a HAR entries list')
    rows = {}
    rejected = 0
    for item in source:
        if len(rows) >= limit:
            rejected += 1
            continue
        try:
            request, response = item['request'], item['response']
            url, method, status = request['url'], request['method'], response['status']
            if origin(url) != expected or method not in {'GET', 'HEAD'} or type(status) is not int or not 200 <= status <= 599:
                raise ValueError('Unscoped or invalid observation')
            version = entry(url, method, status, response['headers'])
            rows[(method, clean_url(url))] = version
        except (KeyError, TypeError, ValueError, AttributeError):
            rejected += 1
    return list(rows.values()), rejected


def normalize(raw, expected):
    findings = {}
    for site in raw.get('site', []):
        for alert in site.get('alerts', []):
            rule = str(alert.get('alertRef') or alert.get('pluginid') or '')
            if not re.fullmatch(r'[0-9]+(?:-[0-9]+)?', rule):
                continue
            for instance in alert.get('instances', []):
                url = instance.get('uri')
                if origin(url) != expected:
                    continue
                target = clean_url(url)
                key = hashlib.sha256(f'zap-passive|{rule}|{target}'.encode()).hexdigest()[:16]
                cwe = str(alert.get('cweid', ''))
                findings[key] = {
                    'id': key, 'scanner': 'zap-passive', 'template': f'zap-{rule}',
                    'title': str(alert.get('name') or alert.get('alert') or f'ZAP {rule}'),
                    'severity': RISK.get(str(alert.get('riskcode')), 'unknown'), 'target': target,
                    'confidence': {'1': 'low', '2': 'medium', '3': 'high'}.get(str(alert.get('confidence')), 'unknown'),
                    'cwe': [f'CWE-{cwe}'] if cwe.isdecimal() and int(cwe) > 0 else [],
                    'evidence': ['zap-passive-raw.json'],
                }
    return list(findings.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target')
    parser.add_argument('out', type=Path)
    parser.add_argument('archive', nargs='*', type=Path)
    parser.add_argument('--max-entries', type=int, default=100)
    args = parser.parse_args()
    report = {'status': 'FAILED', 'target': args.target, 'imported': 0, 'rejected': 0, 'findings': []}
    try:
        expected = origin(args.target)
        if expected is None or not 1 <= args.max_entries <= 500:
            raise ValueError('Invalid ZAP origin or record limit')
        rows = {}
        for archive in args.archive:
            if len(rows) >= args.max_entries:
                report['rejected'] += 1
                break
            records, rejected = load_entries(archive, expected, args.max_entries - len(rows))
            report['rejected'] += rejected
            for version in records:
                request = version['request']
                rows.setdefault((request['method'], request['url']), version)
        report.update(imported=len(rows), status='NOT_APPLICABLE')
        endpoint_path = args.out / 'endpoints.txt'
        if endpoint_path.is_file():
            with endpoint_path.open(encoding='utf-8', errors='replace') as stream:
                urls = {clean_url(line.strip()) for line in stream.read(MAX_ARCHIVE).splitlines()
                        if origin(line.strip()) == expected}
            report['discovered_with_evidence'] = len(urls & {url for _, url in rows})
            report['discovered_without_evidence'] = len(urls - {url for _, url in rows})
        if rows:
            with tempfile.TemporaryDirectory(prefix='zap-passive-', dir=args.out.resolve()) as scratch:
                work = Path(scratch)
                archive = work / 'input.har'
                archive.write_text(json.dumps({'log': {'version': '1.2',
                    'creator': {'name': 'Ronny WebScanner', 'version': '1'}, 'entries': list(rows.values())}}))
                plan = json.loads(PLAN.read_text())
                base = clean_url(args.target)
                authority = base.split('/', 3)[:3]
                base = '/'.join(authority)
                plan['env']['contexts'][0].update(urls=[base], includePaths=[re.escape(base) + r'(?:/.*)?'])
                plan['jobs'][1]['parameters'].update(fileName=str(archive), maxMessages=len(rows))
                plan['jobs'][3]['parameters']['reportDir'] = str(args.out.resolve())
                plan_file = work / 'plan.yaml'
                plan_file.write_text(json.dumps(plan))
                process = subprocess.run(['zap.sh', '-cmd', '-silent', '-notel',
                                          '-dir', str(work / 'home'), '-host', '127.0.0.1',
                                          '-config', 'autoupdate.checkOnStart=false',
                                          '-config', 'autoupdate.downloadNewRelease=false',
                                          '-autorun', str(plan_file)], check=False)
                report['tool_exit_code'] = process.returncode
                raw = json.loads((args.out / 'zap-passive-raw.json').read_text())
                report.update(status='PARTIAL' if process.returncode or report['rejected'] else 'COMPLETED',
                              findings=normalize(raw, expected))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        report.update(status='FAILED', detail=str(exc))
    (args.out / 'zap-passive.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f"ZAP passive: {report['status']} ({report['imported']} observations)")
    return 1 if report['status'] in {'FAILED', 'PARTIAL'} else 0


if __name__ == '__main__':
    raise SystemExit(main())
