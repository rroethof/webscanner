#!/usr/bin/env python3
"""Compare normalized Nuclei results without interpreting failed scans as remediation."""
import json
from pathlib import Path

def read_json(path):
    data = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data, dict):
        raise ValueError(f'{path.name} moet een JSON-object bevatten')
    return data


def load_scan(directory):
    manifest = read_json(directory / 'scan-manifest.json')
    for key in ('target', 'profile'):
        if not isinstance(manifest.get(key), str) or not manifest[key].strip():
            raise ValueError(f'scan-manifest.json mist een geldige waarde voor {key}')

    scanners = manifest.get('scanners')
    if not isinstance(scanners, list) or any(not isinstance(s, dict) for s in scanners):
        raise ValueError('scan-manifest.json mist een geldige scannerlijst')
    nuclei = [s for s in scanners if s.get('name') == 'nuclei']
    if len(nuclei) > 1:
        raise ValueError('scan-manifest.json bevat meerdere statussen voor Nuclei')
    status = nuclei[0].get('status') if nuclei else None

    findings = read_json(directory / 'findings.json').get('findings')
    if not isinstance(findings, list):
        raise ValueError('findings.json mist een geldige bevindingenlijst')
    indexed = {}
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError('findings.json bevat een bevinding die geen object is')
        identifier = finding.get('id')
        if not isinstance(identifier, str) or not identifier.strip():
            raise ValueError('findings.json bevat een bevinding zonder geldige identifier')
        if finding.get('scanner', 'nuclei') == 'nuclei':
            indexed[identifier] = finding
    return manifest, status, indexed

def compare_scans(previous: Path, current: Path):
    scans = []
    for side, directory in (('vorige', previous), ('huidige', current)):
        try:
            scans.append(load_scan(directory))
        except (OSError, ValueError) as exc:
            return {'status': 'NOT_COMPARABLE', 'reason': f'Ongeldig of ontbrekend bewijs in de {side} scan: {exc}'}
    (a, previous_status, old), (b, current_status, new) = scans
    if a.get('target') != b.get('target'):
        return {'status':'NOT_COMPARABLE','reason':'De targets verschillen'}
    if a.get('profile') != b.get('profile'):
        return {'status':'NOT_COMPARABLE','reason':'De scanprofielen verschillen'}
    for side, status in (('vorige', previous_status), ('huidige', current_status)):
        if status != 'COMPLETED':
            return {'status':'NOT_COMPARABLE','reason':f'Nuclei in de {side} scan is niet aantoonbaar voltooid'}
    return {'status':'COMPARABLE','previous':str(previous),'current':str(current),
            'summary':{'new':len(new.keys()-old.keys()),'resolved':len(old.keys()-new.keys()),'unchanged':len(old.keys()&new.keys())},
            'new':[new[k] for k in sorted(new.keys()-old.keys())],
            'resolved':[old[k] for k in sorted(old.keys()-new.keys())],
            'unchanged':[new[k] for k in sorted(old.keys()&new.keys())],
            'limitations':['Alleen Nuclei-bevindingen worden vergeleken','Verschillende Nuclei-templateversies kunnen vergelijkbaarheid beperken','Een verdwenen finding vereist handmatige validatie']}
