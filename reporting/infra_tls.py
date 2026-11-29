"""Observe direct TLS or explicitly authorized SMTP STARTTLS."""
import argparse
from contextlib import ExitStack
import hashlib
from ipaddress import ip_address
import json
import re
import smtplib
import socket
import ssl
import subprocess


def verify_starttls(args, result):
    address = str(args.address)
    endpoint = f'[{address}]:{args.port}' if args.address.version == 6 else f'{address}:{args.port}'
    command = ['openssl', 's_client', '-connect', endpoint, '-starttls', args.mode,
               '-verify_return_error', '-showcerts']
    if args.sni:
        command.extend(('-servername', args.sni, '-verify_hostname', args.sni))
    else:
        command.extend(('-noservername', '-verify_ip', address))
    process = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                             text=True, errors='replace', timeout=args.timeout, check=False)
    error = re.search(r'verify error:num=(\d+):([^\r\n]+)', process.stderr)
    if error:
        result.update(status='CERTIFICATE_REJECTED', certificate_validation='REJECTED',
                      verify_code=int(error[1]), detail=error[2])
        return
    certificate = re.search(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',
                            process.stdout, flags=re.DOTALL)
    if process.returncode == 0 and certificate and 'Verify return code: 0 (ok)' in process.stdout:
        der = ssl.PEM_cert_to_DER_cert(certificate[0])
        result.update(status='OBSERVED', certificate_validation='VERIFIED',
                      certificate_sha256=hashlib.sha256(der).hexdigest())
    else:
        result['detail'] = (process.stderr.strip() or 'OpenSSL did not confirm certificate validation')[-512:]


def connect(args, cleanup):
    if args.mode == 'smtp-starttls':
        client = smtplib.SMTP(local_hostname='[127.0.0.1]', timeout=args.timeout)
        cleanup.callback(client.close)
        code, _ = client.connect(str(args.address), args.port)
        if code != 220:
            raise OSError(f'SMTP greeting returned {code}')
        code, _ = client.ehlo()
        if code != 250 or not client.has_extn('starttls'):
            raise smtplib.SMTPNotSupportedError('SMTP did not advertise STARTTLS')
        code, _ = client.docmd('STARTTLS')
        if code != 220:
            raise OSError(f'SMTP STARTTLS returned {code}')
        return client.sock
    family = socket.AF_INET6 if args.address.version == 6 else socket.AF_INET
    connection = cleanup.enter_context(socket.socket(family))
    connection.settimeout(args.timeout)
    connection.connect((str(args.address), args.port))
    return connection


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('address', type=ip_address)
    parser.add_argument('port', type=int)
    parser.add_argument('timeout', type=float)
    parser.add_argument('--sni')
    parser.add_argument('--mode', choices=['direct', 'smtp-starttls', 'smtp', 'imap', 'pop3', 'ftp', 'ldap'],
                        default='direct')
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = {'port': args.port, 'mode': args.mode, 'status': 'FAILED',
              'certificate_validation': 'NOT_COMPLETED' if args.verify else 'NOT_REQUESTED'}
    try:
        if args.mode not in {'direct', 'smtp-starttls'}:
            if not args.verify:
                parser.error('This STARTTLS mode requires certificate verification')
            verify_starttls(args, result)
            print(json.dumps(result))
            return 1 if result['status'] == 'FAILED' else 0
        if args.verify:
            context = ssl.create_default_context()
        else:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        with ExitStack() as cleanup:
            connection = connect(args, cleanup)
            identity = args.sni or (str(args.address) if args.verify else None)
            with context.wrap_socket(connection, server_hostname=identity) as encrypted:
                certificate = encrypted.getpeercert(binary_form=True)
                result.update(
                    status='OBSERVED', version=encrypted.version(), cipher=encrypted.cipher()[0],
                    certificate_sha256=hashlib.sha256(certificate).hexdigest() if certificate else None,
                    certificate_validation='VERIFIED' if args.verify else 'NOT_REQUESTED',
                )
    except ssl.SSLCertVerificationError as exc:
        result.update(status='CERTIFICATE_REJECTED', certificate_validation='REJECTED',
                      verify_code=exc.verify_code, detail=exc.verify_message)
    except smtplib.SMTPNotSupportedError as exc:
        result.update(status='STARTTLS_UNAVAILABLE', detail=str(exc))
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        result['detail'] = str(exc)
    print(json.dumps(result))
    return 1 if result['status'] == 'FAILED' else 0


if __name__ == '__main__':
    raise SystemExit(main())
