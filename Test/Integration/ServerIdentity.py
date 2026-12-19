"""Replay repeated and changed TLS and SSH keys on the same service and an independent port."""
import json
import sqlite3
import ssl
import struct
import subprocess
import sys
from pathlib import Path

from NegotiationFixture import Capture, SERVER_CERTIFICATE, tls_client_hello, tls_record, tls_server_hello


def tls(leaf):
    def vector(data):
        return len(data).to_bytes(3, 'big') + data

    certificate = tls_record(22, b'\x0b' + vector(vector(vector(leaf))))
    return [(True, tls_client_hello(bytes.fromhex('002f0035'))), (False, tls_server_hello(0x2f) + certificate)]


def ssh(key):
    def field(value):
        return struct.pack('!I', len(value)) + value

    def packet(payload):
        pad = 8 - (5 + len(payload)) % 8
        if pad < 4:
            pad += 8
        return field(bytes([pad]) + payload + bytes(pad))

    banner = b'SSH-2.0-IdentityTest\r\n'
    algorithm = b'ssh-ed25519'
    offers = [b'curve25519-sha256', algorithm, b'aes128-ctr', b'aes128-ctr',
              b'hmac-sha2-256', b'hmac-sha2-256', b'none', b'none', b'', b'']
    kex = packet(b'\x14' + bytes(16) + b''.join(map(field, offers)) + bytes(5))
    reply = packet(b'\x1f' + field(field(algorithm) + field(bytes([key]) * 32)) +
                   field(bytes(32)) + field(field(algorithm) + field(bytes(64))))
    return [(True, banner), (False, banner), (True, kex), (False, kex + reply + packet(b'\x15')),
            (True, packet(b'\x15'))]


def main():
    output = Path(sys.argv[2]).resolve()
    output.mkdir(parents=True)
    pem = (Path(__file__).resolve().parents[1] / 'Fixtures/HttpSpyServer.pem').read_text()
    leaf = ssl.PEM_cert_to_DER_cert(pem[pem.index('-----BEGIN CERTIFICATE'):pem.index('-----END CERTIFICATE-----') + 25])
    capture = Capture()
    for index, (port, messages) in enumerate([
            (443, tls(SERVER_CERTIFICATE)), (443, tls(SERVER_CERTIFICATE)), (443, tls(leaf)), (8443, tls(leaf)),
            (22, ssh(1)), (22, ssh(1)), (22, ssh(2)), (2222, ssh(2))]):
        capture.tcp((192, 0, 2, 1), (192, 0, 2, 2), 42100 + index, port, messages)
    capture.write(output / 'identity.pcap')
    subprocess.run([str(Path(sys.argv[1]).resolve()), '--replay', str(output / 'identity.pcap'),
                    '--db', str(output / 'identity.db')], check=True, timeout=30)
    with sqlite3.connect(output / 'identity.db') as db:
        evidence = [json.loads(row[0])['server_identity'] for row in
                    db.execute('SELECT crypto_json FROM connections ORDER BY source_port')]
        assert [e['key_status'] for e in evidence] == ['First seen', 'Unchanged', 'Changed', 'First seen'] * 2
        for index in (2, 6):
            assert evidence[index]['previous_key_sha256'] == evidence[index - 1]['key_sha256']
        assert evidence[2]['issuer_changed'] and evidence[2]['expires_us'] > 0
        print('TLS certificate and SSH host key changes verified.')


if __name__ == '__main__':
    main()
