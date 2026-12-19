"""Replay application negotiations and check only public evidence survives."""
import json
import sqlite3
import struct
import subprocess
import sys
from pathlib import Path

from NegotiationFixture import Capture, tls_client_hello, tls_server_hello


def main():
    output = Path(sys.argv[2]).resolve()
    output.mkdir(parents=True)
    client, server = (192, 0, 2, 1), (192, 0, 2, 2)
    capture = Capture()
    hello = tls_client_hello(bytes.fromhex("002f0035000a"))
    reply = tls_server_hello(0x2f)

    # Exercise both streams, fragmented replies, mismatched IMAP tags and TLS handoff.
    for index, (port, inquiry, offer, request, answer) in enumerate([
            (25, b'EHLO client\r\n', b'250-STARTTLS\r\n250 HELP\r\n', b'STARTTLS\r\n', b'220 Ready\r\n'),
            (143, b'a CAPABILITY\r\n', b'* CAPABILITY IMAP4rev1 STARTTLS\r\n',
             b'b STARTTLS\r\n', b'a NO ignored\r\nb OK begin\r\n'),
            (110, b'CAPA\r\n', b'+OK\r\nSTLS\r\n.\r\n', b'STLS\r\n', b'+OK\r\n'),
            (21, b'FEAT\r\n', b'211-Features\r\n AUTH TLS\r\n211 End\r\n', b'AUTH TLS\r\n', b'234 Ready\r\n')]):
        capture.tcp(client, server, 41000 + index, port, [
            (True, inquiry), (False, offer), (True, request), (False, answer[:2]),
            (False, answer[2:]), (True, hello), (False, reply)])
    for index, end in enumerate([[(True, b'STARTTLS\r\n'), (False, b'454 Unavailable\r\n')],
                                 [(True, b'QUIT\r\n')], [(True, b'STARTTLS\r\n')]]):
        capture.tcp(client, server, 41004 + index, 25,
                    [(True, b'EHLO client\r\n'), (False, b'250 STARTTLS\r\n')] + end)

    capture.write(output / 'apps.pcap')
    subprocess.run([str(Path(sys.argv[1]).resolve()), '--replay', str(output / 'apps.pcap'),
                    '--db', str(output / 'apps.db')], check=True, timeout=30)
    with sqlite3.connect(output / 'apps.db') as db:
        rows = {port: (protocol, json.loads(metadata)) for port, protocol, metadata in
                db.execute('SELECT source_port,tls_name,crypto_json FROM connections')}
        assert not any(db.execute('SELECT capture_lost,queue_lost,storage_lost FROM capture_sessions').fetchone())
        for index, protocol in enumerate(['SMTP', 'IMAP', 'POP3', 'FTP']):
            label, fields = rows[41000 + index]
            assert label == 'TLS 1.0' and fields['starttls_protocol'] == protocol, fields
            assert fields['starttls_advertised'] and fields['starttls_result'] == 'Accepted', fields
        for index, status in enumerate(['Rejected', 'Skipped', 'Requested']):
            assert rows[41004 + index][1]['starttls_result'] == status, rows[41004 + index]
        assert 'private-marker' not in json.dumps(rows)
        print(f'Application replay verified {len(rows)} observations.')


if __name__ == '__main__':
    main()
