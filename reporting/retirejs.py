"""Scan an explicitly selected directory of collected JavaScript as data."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from urllib.parse import urlsplit

DB_REVISION = '02cd356e6fe5600dc1dbc54b599eba95fad8b601'
DB_SHA256 = '30b6091ae159c9b665e2fb656bd28756e337dee0ac25d5c07e4404100692ca9e'
MAX_TOTAL = 64 * 1024 * 1024


def origin(url):
    if not isinstance(url, str) or '\\' in url or any(c.isspace() or ord(c) < 32 for c in url):
        return None
    try:
        parsed = urlsplit(url)
        if parsed.scheme in {'http', 'https'} and parsed.hostname and parsed.username is None and parsed.port != 0:
            return parsed.scheme, parsed.hostname, parsed.port or (443 if parsed.scheme == 'https' else 80)
    except ValueError:
        pass
    return None


def stage_assets(source, destination, file_limit, target):
    files = {}
    skipped = 0
    total = 0
    aliases = {}
    mapping = source / '.webscanner-assets.json'
    if mapping.is_file() and not mapping.is_symlink():
        with mapping.open(encoding='utf-8') as stream:
            data = json.loads(stream.read(1024 * 1024 + 1))
        if not isinstance(data, dict):
            raise ValueError('Asset provenance must be a JSON object')
        aliases = data
    for directory, dirs, names, directory_fd in os.fwalk(source, follow_symlinks=False):
        dirs.sort()
        for name in sorted(names):
            if Path(name).suffix.lower() not in {'.js', '.mjs', '.cjs'}:
                continue
            relative = (Path(directory) / name).relative_to(source)
            url = aliases.get(relative.as_posix())
            if (url is not None and (origin(target) is None or origin(url) != origin(target))) or len(files) >= 512:
                skipped += 1
                continue
            try:
                info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                if not stat.S_ISREG(info.st_mode) or info.st_size > file_limit or total + info.st_size > MAX_TOTAL:
                    skipped += 1
                    continue
                descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
                with os.fdopen(descriptor, 'rb') as stream:
                    opened = os.fstat(stream.fileno())
                    if not stat.S_ISREG(opened.st_mode):
                        skipped += 1
                        continue
                    data = stream.read(min(file_limit, MAX_TOTAL - total) + 1)
            except OSError:
                skipped += 1
                continue
            if len(data) > file_limit or total + len(data) > MAX_TOTAL:
                skipped += 1
                continue
            asset = destination / relative
            asset.parent.mkdir(parents=True, exist_ok=True)
            asset.write_bytes(data)
            files[str(asset)] = {'path': relative.as_posix(), 'url': url,
                                 'sha256': hashlib.sha256(data).hexdigest()}
            total += len(data)
    return files, skipped


def identifiers(values, pattern):
    return sorted({value.upper() for value in values if isinstance(value, str)
                   and re.fullmatch(pattern, value, re.IGNORECASE)}) if isinstance(values, list) else []


def normalize(raw, files):
    findings = {}
    for entry in raw['data']:
        asset = files.get(entry.get('file'))
        if asset is None:
            continue
        for component in entry.get('results', []):
            name, version = component.get('component'), component.get('version')
            if not isinstance(name, str) or not isinstance(version, str):
                continue
            technique = component.get('detection')
            confidence = {'hash': 'high', 'filecontent': 'medium', 'ast': 'medium'}.get(technique, 'low')
            for vulnerability in component.get('vulnerabilities') or []:
                refs = vulnerability.get('identifiers') or {}
                cves = identifiers(refs.get('CVE'), r'CVE-\d{4}-\d{4,}')
                cwes = identifiers(vulnerability.get('cwe'), r'CWE-\d+')
                advisory = ','.join(cves) or refs.get('githubID') or refs.get('summary') or str(vulnerability.get('info'))
                key = hashlib.sha256(json.dumps(
                    [asset['url'] or asset['path'], name, version, advisory],
                    ensure_ascii=False).encode()).hexdigest()[:16]
                findings[key] = {
                    'id': key, 'scanner': 'retirejs', 'title': str(refs.get('summary') or f'{name} {version}'),
                    'target': asset['url'] or asset['path'], 'severity': str(vulnerability.get('severity', 'unknown')),
                    'template': 'retirejs-library-advisory', 'component': name, 'version': version,
                    'confidence': confidence, 'cve': cves, 'cwe': cwes, 'asset': asset,
                    'detection': technique,
                    'evidence': ['retirejs-raw.json'],
                }
    return list(findings.values())


def correlate(nuclei, retirement):
    remaining = []
    for finding in retirement:
        cves = set(finding['cve'])
        match = next((item for item in nuclei if finding['asset']['url']
                      and item['target'] == finding['asset']['url']
                      and cves and cves <= set(item.get('cve', []))), None)
        if match is None:
            remaining.append(finding)
        else:
            match.setdefault('corroboration', []).append(finding)
    return remaining


def link_osv(path, findings):
    try:
        report = json.loads(path.read_text(encoding='utf-8'))
        affected = {}
        for source in report['results']:
            for entry in source.get('packages', []):
                package = entry['package']
                if package.get('ecosystem') != 'npm':
                    continue
                key = (package['name'].lower(), package['version'])
                for advisory in entry.get('vulnerabilities', []):
                    aliases = identifiers([advisory['id'], *advisory.get('aliases', [])], r'CVE-\d{4}-\d{4,}')
                    affected.setdefault(key, set()).update(aliases)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return
    for finding in findings:
        shared = affected.get((finding['component'].lower(), finding['version']), set()) & set(finding['cve'])
        if shared:
            finding['dependency_evidence'] = {'source': path.name, 'cve': sorted(shared)}


def read_result(out, target, exit_code=None):
    try:
        result = json.loads((out / 'retirejs.json').read_text(encoding='utf-8'))
        if result['target'] != target or result['database_revision'] != DB_REVISION:
            raise ValueError('Retire.js evidence does not match this scan')
        if result['status'] not in {'FAILED', 'PARTIAL', 'NOT_APPLICABLE', 'COMPLETED'}:
            raise ValueError('Invalid Retire.js status')
        if not isinstance(result['findings'], list):
            raise ValueError('Invalid Retire.js findings')
        return result
    except FileNotFoundError:
        if exit_code is None:
            return None
        return {'status': 'FAILED', 'detail': f'Retire.js stage exited with {exit_code}', 'findings': []}
    except (OSError, ValueError, KeyError, TypeError):
        return {'status': 'FAILED', 'detail': 'Invalid Retire.js evidence', 'findings': []}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('assets', type=Path)
    parser.add_argument('out', type=Path)
    parser.add_argument('target')
    parser.add_argument('file_limit', type=int)
    args = parser.parse_args()
    result = {'status': 'FAILED', 'target': args.target, 'files': 0, 'skipped_files': 0,
              'database_revision': DB_REVISION, 'database_sha256': DB_SHA256, 'findings': []}
    try:
        if not args.assets.is_dir() or args.assets.is_symlink() or not 1 <= args.file_limit <= 16 * 1024 * 1024:
            raise ValueError('Provide an asset directory and a file limit between 1 and 16777216 bytes')
        if args.out.resolve().is_relative_to(args.assets.resolve()):
            raise ValueError('The output directory cannot be inside the asset directory')
        database = Path(os.environ.get('RETIREJS_DATABASE', '/opt/retirejs/jsrepository.json')).resolve(strict=True)
        if not database.is_file() or hashlib.sha256(database.read_bytes()).hexdigest() != DB_SHA256 or ',' in str(database):
            raise ValueError('Retire.js vulnerability database checksum mismatch')
        with tempfile.TemporaryDirectory(prefix='retirejs-', dir=args.out) as temporary:
            work = Path(temporary)
            stage = work / 'assets'
            stage.mkdir()
            files, skipped = stage_assets(args.assets.resolve(), stage, args.file_limit, args.target)
            result.update(files=len(files), skipped_files=skipped,
                          status='PARTIAL' if skipped else 'NOT_APPLICABLE')
            if files:
                binary = shutil.which('retire')
                if not binary:
                    raise ValueError('Retire.js executable not found')
                raw_path = args.out.resolve() / 'retirejs-raw.json'
                command = [binary, '--path', str(stage.resolve()), '--jsrepo', str(database), '--nocache',
                           '--ext', 'js,mjs,cjs', '--deep', '--outputformat', 'json', '--outputpath', str(raw_path)]
                env = {'PATH': os.defpath + ':/usr/local/bin', 'HOME': str(work.resolve()), 'LC_ALL': 'C'}
                process = subprocess.run(command, cwd=work, env=env, check=False)
                result['tool_exit_code'] = process.returncode
                if process.returncode not in {0, 13}:
                    raise ValueError(f'Retire.js exited with code {process.returncode}')
                raw = json.loads(raw_path.read_text(encoding='utf-8'))
                result.update(status='PARTIAL' if raw.get('errors') or skipped else 'COMPLETED',
                              version=raw.get('version'), findings=normalize(raw, files))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        result.update(status='FAILED', detail=str(exc))
    (args.out / 'retirejs.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(f"Retire.js: {result['status']} ({result['files']} assets)")
    return 1 if result['status'] in {'FAILED', 'PARTIAL'} else 0


if __name__ == '__main__':
    raise SystemExit(main())
