"""Observe the negotiated TLS parameters with a single direct handshake."""
import argparse
import hashlib
from ipaddress import ip_address
import json
import socket
import ssl


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('address', type=ip_address)
    parser.add_argument('port', type=int)
    parser.add_argument('timeout', type=float)
    parser.add_argument('--sni')
    args = parser.parse_args()
    result = {'port': args.port, 'status': 'FAILED'}
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        family = socket.AF_INET6 if args.address.version == 6 else socket.AF_INET
        with socket.socket(family) as connection:
            connection.settimeout(args.timeout)
            connection.connect((str(args.address), args.port))
            with context.wrap_socket(connection, server_hostname=args.sni) as encrypted:
                certificate = encrypted.getpeercert(binary_form=True)
                result.update(
                    status='OBSERVED', version=encrypted.version(), cipher=encrypted.cipher()[0],
                    certificate_sha256=hashlib.sha256(certificate).hexdigest() if certificate else None,
                )
    except OSError as exc:
        result['detail'] = str(exc)
    print(json.dumps(result))
    return 0 if result['status'] == 'OBSERVED' else 1


if __name__ == '__main__':
    raise SystemExit(main())
