"""Observe direct TLS or explicitly authorized SMTP STARTTLS."""
import argparse
from contextlib import ExitStack
import hashlib
from ipaddress import ip_address
import json
import smtplib
import socket
import ssl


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
    parser.add_argument('--mode', choices=['direct', 'smtp-starttls'], default='direct')
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = {'port': args.port, 'mode': args.mode, 'status': 'FAILED',
              'certificate_validation': 'NOT_COMPLETED' if args.verify else 'NOT_REQUESTED'}
    try:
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
    except OSError as exc:
        result['detail'] = str(exc)
    print(json.dumps(result))
    return 1 if result['status'] == 'FAILED' else 0


if __name__ == '__main__':
    raise SystemExit(main())
