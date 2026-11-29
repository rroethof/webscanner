"""Check mail policy using the pinned checkdmarc parsers and scoped DNS evidence."""
import argparse
import base64
import hashlib
import json
import re
from pathlib import Path

from dns_policy import LABEL, query, target_domain


def selector_name(value):
    if not all(LABEL.fullmatch(label) for label in value.lower().split('.')):
        raise argparse.ArgumentTypeError('Invalid DKIM selector')
    return value.lower()


class EvidenceResolver:
    """Keep library-driven lookups from expanding the authorized DNS scope."""

    lifetime = 1

    def __init__(self):
        self.blocked = False

    def resolve(self, *_args, **_kwargs):
        self.blocked = True
        raise RuntimeError('Additional DNS lookups are outside this evidence check')


def evaluate(queries, domain, selectors):
    import dns.exception
    import dns.rdata
    from checkdmarc import dmarc, mta_sts, smtp_tls_reporting, spf

    selectors = sorted(set(selectors))
    specifications = [
        ('SPF', domain + '.', r'(?i)v=spf1(?: |$)', spf.parse_spf_record, spf.SPFError),
        ('DMARC', '_dmarc.' + domain + '.', r'v[ \t]*=[ \t]*DMARC1[ \t]*(?:;|$)',
         dmarc.parse_dmarc_record, dmarc.DMARCError),
        ('MTA-STS', '_mta-sts.' + domain + '.', r'v[ \t]*=[ \t]*STSv1[ \t]*(?:;|$)',
         mta_sts.parse_mta_sts_record, mta_sts.MTASTSError),
        ('TLS-RPT', '_smtp._tls.' + domain + '.', r'v[ \t]*=[ \t]*TLSRPTv1[ \t]*(?:;|$)',
         smtp_tls_reporting.parse_smtp_tls_reporting_record, smtp_tls_reporting.SMTPTLSReportingError),
    ]
    checks = []
    for kind, owner, pattern, parser, error_type in specifications:
        source = next((item for item in queries if item.get('name') == owner and item.get('type') == 'TXT'), {})
        check = {'policy': kind, 'owner': owner, 'status': 'UNVERIFIED'}
        checks.append(check)
        try:
            records = policy_records(source, pattern, dns.rdata)
        except (ValueError, dns.exception.DNSException):
            continue
        if records is None:
            continue
        if not records:
            check['status'] = 'ABSENT'
        elif len(records) > 1:
            check['status'] = 'DUPLICATE'
        else:
            resolver = EvidenceResolver()
            try:
                if kind in {'SPF', 'DMARC'}:
                    parsed = parser(records[0], domain, resolver=resolver, retries=0)
                else:
                    parsed = parser(records[0])
                if not resolver.blocked:
                    check.update(status='PARSED', parsed=parsed)
            except (error_type, RuntimeError) as exc:
                if not resolver.blocked:
                    if not isinstance(exc, error_type):
                        raise
                    check.update(status='INVALID', detail=str(exc))
            if resolver.blocked:
                check.update(status='PARTIAL', detail='This policy requires additional DNS lookups')
    for selector in selectors:
        owner = f'{selector}._domainkey.{domain}.'
        source = query(owner, 'TXT')
        check = {'policy': 'DKIM', 'owner': owner, 'status': 'UNVERIFIED', 'dns': source}
        checks.append(check)
        try:
            records = policy_records(source, r'(?i)(?:[^;]*;)*[ \t]*p[ \t]*=|v[ \t]*=[ \t]*DKIM1[ \t]*(?:;|$)', dns.rdata)
        except (ValueError, dns.exception.DNSException):
            continue
        if records is None:
            continue
        if not records:
            check['status'] = 'ABSENT'
        elif len(records) > 1:
            check['status'] = 'DUPLICATE'
        else:
            keys = re.findall(r'(?:^|;)\s*p\s*=([^;]*)', records[0], re.IGNORECASE)
            try:
                if len(keys) != 1:
                    raise ValueError('Expected exactly one DKIM public-key tag')
                value = ''.join(keys[0].split())
                if value:
                    base64.b64decode(value, validate=True)
                check['status'] = 'PARSED' if value else 'REVOKED'
            except ValueError as exc:
                check.update(status='INVALID', detail=str(exc))
    return checks


def policy_records(source, pattern, rdata):
    if source.get('alias'):
        return None
    if source.get('status') == 'NXDOMAIN':
        return []
    if source.get('status') != 'NOERROR':
        return None
    records = set()
    for record in source['records']:
        txt = rdata.from_text('IN', 'TXT', record)
        value = b''.join(txt.strings).decode('utf-8')
        if re.match(pattern, value):
            records.add(value)
    return sorted(records)


def read_result(path, target):
    try:
        result = json.loads(path.read_text(encoding='utf-8'))
        domain = target_domain(target)
        if not isinstance(result, dict) or result.get('domain') != domain or result.get('schema_version') != 1:
            raise ValueError('Invalid mail policy evidence')
        if result['status'] not in {'COMPLETED', 'PARTIAL'} or not isinstance(result['checks'], list):
            raise ValueError('Invalid mail policy results')
        findings = {}
        for check in result['checks']:
            kind, owner, status = check['policy'], check['owner'], check['status']
            owners = {'SPF': domain + '.', 'DMARC': '_dmarc.' + domain + '.',
                      'MTA-STS': '_mta-sts.' + domain + '.', 'TLS-RPT': '_smtp._tls.' + domain + '.'}
            if kind == 'DKIM':
                suffix = '._domainkey.' + domain + '.'
                if not owner.endswith(suffix) or selector_name(owner[:-len(suffix)]) != owner[:-len(suffix)]:
                    raise ValueError('Invalid DKIM owner')
            elif kind not in owners or owners[kind] != owner:
                raise ValueError('Invalid mail policy owner')
            # Duplicate SPF and DMARC records are already normalized by dns_policy.
            if status != 'INVALID' and (status != 'DUPLICATE' or kind in {'SPF', 'DMARC'}):
                continue
            rule = f'{kind.lower()}-{status.lower()}'
            identifier = hashlib.sha256(f'checkdmarc|{rule}|{owner}'.encode()).hexdigest()[:16]
            findings[identifier] = {
                'id': identifier, 'scanner': 'checkdmarc', 'title': f'{kind}: {status.lower()}',
                'target': owner, 'severity': 'medium', 'template': rule,
                'evidence': ['checkdmarc.json'],
            }
        return {'status': result['status'], 'source': path.name, 'findings': list(findings.values())}
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, argparse.ArgumentTypeError):
        return {'status': 'FAILED', 'findings': []}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target')
    parser.add_argument('directory', type=Path)
    parser.add_argument('selectors', nargs='*', type=selector_name)
    args = parser.parse_args()
    try:
        domain = target_domain(args.target)
        if len(args.selectors) > 10 or any(len(f'{s}._domainkey.{domain}') > 253 for s in args.selectors):
            raise ValueError('Provide up to ten DKIM selectors with valid DNS name lengths')
        evidence = json.loads((args.directory / 'dns-policy.json').read_text(encoding='utf-8'))
        if evidence['domain'] != domain or evidence['schema_version'] != 1:
            raise ValueError('DNS evidence does not match the target')
        checks = evaluate(evidence['queries'], domain, args.selectors)
    except (OSError, ValueError, KeyError, ImportError, argparse.ArgumentTypeError) as exc:
        parser.exit(1, f'Mail policy failed: {exc}\n')
    status = 'PARTIAL' if any(c['status'] in {'PARTIAL', 'UNVERIFIED'} for c in checks) else 'COMPLETED'
    (args.directory / 'checkdmarc.json').write_text(json.dumps(
        {'schema_version': 1, 'domain': domain, 'status': status, 'checks': checks},
        indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print(f'Mail policy: {status}')
    return 1 if status == 'PARTIAL' else 0


if __name__ == '__main__':
    raise SystemExit(main())
