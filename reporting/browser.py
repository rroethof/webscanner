"""Observe an authorized web origin in a disposable Chromium context."""
import argparse
import hashlib
import http.client
from ipaddress import ip_address
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
from threading import Thread
from urllib.parse import urlsplit, urlunsplit

from retirejs import origin
from zap_passive import entry as archive_entry

INIT = """() => {
  window.__webscannerCsp = 0;
  document.addEventListener('securitypolicyviolation', () => window.__webscannerCsp++);
}"""


def safe_url(url):
    """Report origin only for external requests and suppress URL credentials and query data."""
    try:
        parsed = urlsplit(url)
        if not parsed.hostname:
            return parsed.scheme + ':'
        host = f'[{parsed.hostname}]' if ':' in parsed.hostname else parsed.hostname
        return urlunsplit((parsed.scheme, host + (f':{parsed.port}' if parsed.port else ''), '', '', ''))
    except ValueError:
        return ''


def request_allowed(url, method, expected):
    return method in {'GET', 'HEAD'} and origin(url) == expected


def navigation_key(url):
    parsed = urlsplit(url)
    return origin(url), parsed.path or '/', parsed.query


def bounded_fetch(url, method, address, timeout, limit):
    parsed = urlsplit(url)
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    connection = (http.client.HTTPSConnection(parsed.hostname, port, timeout=timeout,
                                              context=ssl.create_default_context())
                  if parsed.scheme == 'https' else http.client.HTTPConnection(parsed.hostname, port, timeout=timeout))
    connection._create_connection = lambda _target, timeout, *_args: socket.create_connection(
        (str(address), port), timeout)
    try:
        path = urlunsplit(('', '', parsed.path or '/', parsed.query, ''))
        connection.request(method, path, headers={'Accept-Encoding': 'identity'})
        response = connection.getresponse()
        if 300 <= response.status < 400:
            return response.status, {}, b'', response.getheader('Location', ''), []
        cookies = []
        for name, value in response.getheaders():
            if name.lower() == 'set-cookie':
                attrs = {part.strip().split('=', 1)[0].lower(): part.partition('=')[2].strip().lower()
                         for part in value.split(';')[1:]}
                same_site = attrs.get('samesite')
                cookies.append({'secure': 'secure' in attrs, 'http_only': 'httponly' in attrs,
                                'same_site': same_site if same_site in {'strict', 'lax', 'none'} else 'unspecified'})
        headers = {name.lower(): value for name, value in response.getheaders()
                   if name.lower() in {'content-type', 'content-security-policy',
                                       'content-security-policy-report-only', 'content-encoding',
                                       'access-control-allow-origin', 'x-content-type-options'}}
        if headers.get('content-encoding', 'identity').lower() != 'identity':
            raise ValueError('Unsupported compressed response')
        body = response.read(limit + 1)
        if len(body) > limit:
            raise ValueError('Response too large')
        return response.status, headers, body, '', cookies
    finally:
        connection.close()


def observe(args):
    from playwright.sync_api import Error, sync_playwright

    expected = origin(args.target)
    if expected is None or os.geteuid() == 0:
        raise ValueError('Browser requires an HTTP(S) origin and a non-root account')
    report = {'status': 'PARTIAL', 'origin': safe_url(args.target), 'document_loaded': False, 'requests': 0, 'blocked': 0,
              'redirects': 0, 'external_origins': [], 'javascript_assets': 0, 'api_requests': 0,
              'websocket_attempts': 0, 'console_errors': 0, 'csp_violations': 0, 'cookies': [],
              'csp': None, 'mixed_content': 0, 'findings': []}
    external, assets = set(), {}
    archive = []
    api, sockets = set(), set()
    remaining = 32 * 1024 * 1024
    destination = args.out / 'javascript'
    destination.mkdir()
    # Chromium's native network stack can reach only a loopback deny proxy.
    with socketserver.TCPServer(('127.0.0.1', 0), DenyProxy) as proxy, sync_playwright() as playwright:
        proxy_thread = Thread(target=proxy.serve_forever, daemon=True)
        proxy_thread.start()
        print('Playwright: launching sandboxed Chromium', flush=True)
        browser = playwright.chromium.launch(
            chromium_sandbox=True, executable_path=args.chromium, timeout=8000,
            args=[f'--proxy-server=http://127.0.0.1:{proxy.server_address[1]}',
                  '--proxy-bypass-list=<-loopback>', '--disable-quic', '--disable-background-networking',
                  '--force-webrtc-ip-handling-policy=disable_non_proxied_udp'],
        )
        context = browser.new_context(service_workers='block', accept_downloads=False)
        context.add_init_script('(' + INIT + ')()')
        page = context.new_page()
        context.set_default_timeout(3500)
        print('Playwright: observing authorized document', flush=True)

        def websocket(route):
            report['websocket_attempts'] += 1
            if len(sockets) < 100:
                sockets.add(safe_url(route.url))
            # Never call connect_to_server; Playwright handles this locally.

        context.route_web_socket('**/*', websocket)
        def route_request(route):
            nonlocal remaining
            request = route.request
            report['requests'] += 1
            if request.resource_type in {'fetch', 'xhr'}:
                report['api_requests'] += 1
                if len(api) < 100:
                    path = urlsplit(request.url).path
                    api.add((request.method, safe_url(request.url), hashlib.sha256(path.encode()).hexdigest()))
            if expected[0] == 'https' and request.url.startswith('http:'):
                report['mixed_content'] += 1
            repeat_navigation = request.is_navigation_request() and (
                navigation_key(request.url) != navigation_key(args.target)
                or request.frame != page.main_frame or report['document_loaded']
            )
            if repeat_navigation or not request_allowed(request.url, request.method, expected) or report['requests'] > 100:
                report['blocked'] += 1
                if origin(request.url) not in {None, expected}:
                    external.add(safe_url(request.url))
                route.abort()
                return
            try:
                status, headers, body, redirect, cookies = bounded_fetch(
                    request.url, request.method, args.address, 3, min(args.max_bytes, remaining))
            except (OSError, ValueError, http.client.HTTPException):
                report['blocked'] += 1
                route.abort()
                return
            if 300 <= status < 400:
                report['redirects'] += 1
                if origin(redirect) not in {None, expected}:
                    external.add(safe_url(redirect))
                route.abort()
                return
            remaining -= len(body)
            report['cookies'].extend(cookies[:20])
            document = request.is_navigation_request() and request.frame == page.main_frame
            if document:
                report['document_loaded'] = 200 <= status < 300
                if report['document_loaded'] and not archive:
                    archive.append(archive_entry(args.target, request.method, status, [
                        {'name': key, 'value': value} for key, value in headers.items()
                    ]))
                report['csp'] = {
                    'enforced': 'content-security-policy' in headers,
                    'report_only': 'content-security-policy-report-only' in headers,
                    'unsafe_inline_token': "'unsafe-inline'" in headers.get('content-security-policy', '').lower(),
                    'unsafe_eval_token': "'unsafe-eval'" in headers.get('content-security-policy', '').lower(),
                }
            if request.resource_type == 'script' and body and status == 200:
                name = hashlib.sha256(body).hexdigest() + '.js'
                if name not in assets:
                    (destination / name).write_bytes(body)
                    # A query string or an arbitrary path may carry a session token.
                    # Persist only the content hash; omit remote URL provenance.
                    assets[name] = True
            route.fulfill(status=status, headers=headers, body=body)

        context.route('**/*', route_request)
        page.on('console', lambda message: increment(report, 'console_errors') if message.type == 'error' else None)
        page.on('pageerror', lambda _error: increment(report, 'console_errors'))
        try:
            page.goto(args.target, wait_until='domcontentloaded', timeout=5000)
            page.wait_for_timeout(500)
            report['csp_violations'] = page.evaluate(
                'Number.isSafeInteger(window.__webscannerCsp) ? Math.max(0, window.__webscannerCsp) : 0')
            if expected[0] == 'https':
                references = page.locator('script[src],img[src],iframe[src],link[href],video[src],audio[src]').evaluate_all(
                    """elements => elements.filter(el => {
                        const url = el.src || el.href;
                        return typeof url === 'string' && url.startsWith('http:');
                    }).length"""
                )
                report['mixed_content'] = max(report['mixed_content'], references)
            if args.screenshot and report['document_loaded']:
                screenshot = page.screenshot(timeout=3000)
                if len(screenshot) <= args.max_bytes:
                    (args.out / 'browser.png').write_bytes(screenshot)
                    report['screenshot'] = True
        except Error:
            pass
        finally:
            browser.close()
            proxy.shutdown()

    report.update(javascript_assets=len(assets), external_origins=sorted(external),
                  api_endpoints=[{'method': method, 'origin': host, 'path_sha256': path}
                                 for method, host, path in sorted(api)],
                  websocket_origins=sorted(sockets),
                  status='COMPLETED' if report['document_loaded'] and not report['blocked']
                  and not report['redirects'] else 'PARTIAL')
    for rule, title, condition in (
        ('browser-csp-missing', 'CSP ontbreekt op het hoofddocument',
         report['document_loaded'] and report['csp'] is not None and not report['csp']['enforced']),
        ('browser-mixed-content', 'Browser zag mixed content', report['mixed_content'] > 0),
        ('browser-cookie-insecure', 'HTTPS-respons zet een cookie zonder Secure',
         expected[0] == 'https' and any(not cookie['secure'] for cookie in report['cookies'])),
        ('browser-cookie-samesite-none', 'Cookie gebruikt SameSite=None zonder Secure',
         any(cookie['same_site'] == 'none' and not cookie['secure'] for cookie in report['cookies'])),
    ):
        if condition:
            target = safe_url(args.target)
            report['findings'].append({'id': hashlib.sha256(f'{rule}|{target}'.encode()).hexdigest()[:16],
                                       'scanner': 'playwright', 'target': target, 'title': title,
                                       'severity': 'low', 'template': rule, 'evidence': ['browser.json']})
    if archive:
        (args.out / 'browser-headers.har').write_text(json.dumps({
            'log': {'version': '1.2', 'creator': {'name': 'Ronny WebScanner', 'version': '1'},
                    'entries': archive},
        }), encoding='utf-8')
    return report


def increment(report, key):
    report[key] += 1


class DenyProxy(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(0.1)
            self.request.recv(8192)
            self.request.sendall(b'HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target')
    parser.add_argument('address')
    parser.add_argument('out', type=Path)
    parser.add_argument('--max-bytes', type=int, default=4194304)
    parser.add_argument('--screenshot', action='store_true')
    parser.add_argument('--chromium')
    args = parser.parse_args()
    try:
        if '%' in args.address or not 1 <= args.max_bytes <= 16 * 1024 * 1024:
            raise ValueError('Invalid browser limits or IP address')
        args.address = ip_address(args.address)
        report = observe(args)
    except (OSError, ValueError, ImportError):
        report = {'status': 'FAILED', 'detail': 'Browser unavailable or invalid scope', 'findings': []}
    except Exception:
        report = {'status': 'FAILED', 'detail': 'Chromium analysis failed', 'findings': []}
    (args.out / 'browser.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print('Playwright: ' + report['status'])
    return 0 if report['status'] == 'COMPLETED' else 1


if __name__ == '__main__':
    raise SystemExit(main())
