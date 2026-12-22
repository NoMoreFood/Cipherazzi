"""Replay clear handshake metadata on legacy, tunneled, datagram and link-layer transports."""
import base64
import binascii
import json
import sqlite3
import struct
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from NegotiationFixture import Capture, tls_client_hello, tls_server_hello

FIXTURE = Path(__file__).resolve().parents[1] / 'Fixtures' / 'quic-versions.json'
MARKER = b'private-fixture-value'
CLIENT, SERVER = (192, 0, 2, 10), (192, 0, 2, 11)


def generate_quic():
    # Only fixture generation needs aioquic. The late drafts use the v1 Initial layout with three salt profiles.
    from unittest.mock import patch
    from aioquic.buffer import Buffer
    from aioquic.quic import crypto
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    from aioquic.quic.packet import pull_quic_header

    packets = {}
    for number in [*range(27, 35), 1, 2]:
        version = {1: 1, 2: 0x6b3343cf}.get(number, 0xff000000 | number)
        salt = crypto.INITIAL_SALT_VERSION_1
        if 27 <= number <= 28:
            salt = bytes.fromhex('c3eef712c72ebb5a11a7d2432bb46365bef9f502')
        elif 29 <= number <= 32:
            salt = bytes.fromhex('afbfec289993d24c9e9786f19c6111e04390a899')
        with patch.object(crypto, 'INITIAL_SALT_VERSION_1', salt):
            config = QuicConfiguration(server_name='files.example', supported_versions=[version],
                                       alpn_protocols=['smb-test'] if number == 2 else ['h3', 'smb'])
            connection = QuicConnection(configuration=config)
            connection.connect(('192.0.2.11', 443), now=0)
            packet = connection.datagrams_to_send(now=0)[0][0]
            initial = pull_quic_header(Buffer(data=packet), host_cid_length=8)
            server_config = QuicConfiguration(is_client=False, supported_versions=[version],
                                              alpn_protocols=config.alpn_protocols)
            identity = FIXTURE.with_name('HttpSpyServer.pem')
            server_config.load_cert_chain(identity, identity)
            server = QuicConnection(configuration=server_config,
                                    original_destination_connection_id=initial.destination_cid)
            server.receive_datagram(packet, ('192.0.2.10', 52000), now=0.001)
            reply = server.datagrams_to_send(now=0.002)[0][0]
            length = pull_quic_header(Buffer(data=reply), host_cid_length=8).packet_length
            packets[number] = [base64.b64encode(data).decode() for data in (packet, reply[:length])]
    FIXTURE.write_text(json.dumps(packets, indent=2) + '\n', encoding='ascii')


def legacy_ssh(capture):
    def packet(message):
        length = len(message) + 4
        body = bytes(8 - length % 8) + message
        crc = binascii.crc32(body, 0xffffffff) ^ 0xffffffff
        return struct.pack('>I', length) + body + struct.pack('>I', crc)

    def key(bits):
        return struct.pack('>I', bits) + b'\0\x11\x01\0\x01' + struct.pack('>H', bits) + b'\xff' * (bits // 8)

    public = packet(b'\x02' + bytes(8) + key(768) + key(1024) + struct.pack('>III', 0, 0x48, 0x0c))
    private = b'\xff' + MARKER.ljust(127, b'\xff')
    choice = packet(b'\x03\x03' + bytes(8) + b'\x04\0' + private + bytes(4))
    compatible = (False, b'SSH-1.99-fixture\r\n')
    client = (True, b'SSH-1.5-client\r\n')
    capture.tcp(CLIENT, SERVER, 42001, 22, [compatible, client, (False, public[:13]), (False, public[13:]),
                                          (True, choice)])
    capture.tcp(CLIENT, SERVER, 42002, 22, [compatible, (True, b'SSH-2.0-client\r\n')])
    bad_crc = public[:-1] + bytes([public[-1] ^ 1])
    capture.tcp(CLIENT, SERVER, 42003, 22, [client, (False, b'SSH-1.5-fixture\r\n' + bad_crc)])


def google_quic(capture):
    values = [(b'SNI\0', b'files.example'), (b'STK\0', MARKER), (b'AEAD', b'AESGCC20'), (b'KEXS', b'C255')]
    table = b'CHLO' + struct.pack('<HH', len(values), 0)
    data = b''
    for name, item in sorted(values, key=lambda pair: int.from_bytes(pair[0], 'little')):
        data += item
        table += name + struct.pack('<I', len(data))
    for version in (34, 39, 43, 46):
        label = f'Q{version:03}'.encode()
        header = (b'\xc3' + label + b'\x50' + bytes(8) + bytes(4) if version == 46 else
                  b'\x09' + bytes(8) + label + b'\x01')
        length = struct.pack('<H' if version < 39 else '>H', len(table + data))
        packet = header + bytes(12) + b'\xa0\x01' + length + table + data
        capture.udp(CLIENT, SERVER, 42000 + version, 443, packet)
        capture.udp(CLIENT, SERVER, 42901, 443, packet[:-1])

    # A rejected inchoate CHLO is followed by a full CHLO at a nonzero crypto stream offset.
    header = b'\x19' + b'clientidQ043'
    first = b'CHLO' + struct.pack('<HH4sI', 1, 0, b'PAD\0', 1024) + bytes(1024)
    capture.udp(CLIENT, SERVER, 42044, 443, header + b'\0\x01' + bytes(12) + b'\x80\x01' + first)
    retry = header + b'\0\x02' + bytes(12) + b'\x84\x01' + struct.pack('>H', len(first))
    capture.udp(CLIENT, SERVER, 42044, 443, retry + table + data)
    capture.udp(CLIENT, SERVER, 42905, 443, retry[:-1] + table + data)


def dtls_reply():
    body = b'\xfe\xfd' + bytes(range(32)) + bytes.fromhex('00c02f00')
    length = len(body).to_bytes(3, 'big')
    handshake = b'\x02' + length + bytes(5) + length + body
    return b'\x16\xfe\xfd' + bytes(8) + struct.pack('>H', len(handshake)) + handshake


def sctp(capture):
    def chunk(kind, flags, data):
        return struct.pack('>BBH', kind, flags, 4 + len(data)) + data + bytes(-len(data) % 4)

    init = struct.pack('>IIHHI', 1001, 65536, 8, 16, 199)
    parameters = struct.pack('>HHHH', 0x8004, 8, 1, 3) + struct.pack('>HHB', 0x8003, 5, 0)
    first = struct.pack('>HHII', 42100, 5000, 0, 0) + chunk(1, 0, init + parameters)
    capture.add(CLIENT, SERVER, 132, first)
    capture.add(CLIENT, SERVER, 132, first[:-1])
    auth = chunk(15, 0, struct.pack('>HH', 42, 3) + MARKER.ljust(32, b'\0'))
    data = struct.pack('>IHHI', 201, 0, 0, 0) + dtls_reply()
    common = struct.pack('>HHII', 5000, 42100, 1001, 0)
    capture.add(SERVER, CLIENT, 132, common + chunk(11, 0, b''))
    capture.add(SERVER, CLIENT, 132, common + auth + chunk(0, 3, data))
    capture.add(SERVER, CLIENT, 132, common + chunk(0, 2, data))
    capture.add(SERVER, CLIENT, 132, struct.pack('>HHII', 42902, 42100, 1002, 0) + chunk(0, 2, data))


def rdp_udp(capture):
    for port, version, mode in [(42201, 2, 0), (42202, 1, 0x200), (42203, 0x101, 0)]:
        def setup(response):
            flags = 0x1001 | mode | (4 if response else 0)
            head = struct.pack('>IHHIHHHH', 100 if response else 0xffffffff, 32, flags, 200 if response else 100,
                               1200, 1200, 1, version)
            if version == 0x101 and not response:
                head += MARKER.ljust(32, b'\0')
            return head.ljust(1200, b'\0')

        def data(sequence, payload):
            if version == 0x101:
                packet = bytearray(struct.pack('<BHHH', 0, 4, sequence, sequence) + payload)
                packet[0], packet[7] = packet[7], packet[0]
                return bytes(packet)
            return struct.pack('>IHHII', 200, 32, 8, sequence, sequence) + payload

        capture.udp(CLIENT, SERVER, port, 3389, setup(False))
        capture.udp(SERVER, CLIENT, 3389, port, setup(True))
        if not mode:
            hello = tls_client_hello(bytes.fromhex('002f'))
            capture.udp(CLIENT, SERVER, port, 3389, data(101, hello[:17]))
            capture.udp(CLIENT, SERVER, port, 3389, data(102, hello[17:]))
        capture.udp(SERVER, CLIENT, 3389, port, data(201, dtls_reply() if mode else tls_server_hello(0x2f)))
    capture.udp(CLIENT, SERVER, 42903, 3389, setup(False)[:24])


def tunnels(capture):
    def control(kind):
        return struct.pack('>HHIHHHBB', 156, 1, 0x1a2b3c4d, kind, 0, 0x100, int(kind == 2), 0).ljust(156, b'\0')

    request = control(1)
    capture.tcp(CLIENT, SERVER, 42300, 1723, [(True, request[:9]), (True, request[9:]), (False, control(2))])
    capture.tcp(CLIENT, SERVER, 42904, 1723, [(True, request[:7] + b'\0' + request[8:])])
    lcp = bytes.fromhex('ff03 c021 01010009 0305c22381')
    ccp = bytes.fromhex('ff03 80fd 0201000a 120601000040')
    pap = bytes.fromhex('ff03 c023 0101') + struct.pack('>HBB', 6 + len(MARKER), 0, len(MARKER)) + MARKER
    for sequence, ppp in enumerate((lcp, ccp, pap)):
        capture.add(CLIENT, SERVER, 47, struct.pack('>HHHHI', 0x3001, 0x880b, len(ppp), 77, sequence) + ppp)
    capture.add(CLIENT, SERVER, 47, struct.pack('>HHHHI', 0x3001, 0x880b, 100, 78, 1) + lcp)

    def avp(kind, value):
        return struct.pack('>HHH', 0x8006 + len(value), 0, kind) + value

    def tunnel(version, attributes):
        return struct.pack('>HHII', 0xc800 | version, 12 + len(attributes), 0, 0) + attributes

    message = avp(0, b'\0\x01')
    request = tunnel(2, message + avp(9, b'\0\x11') + avp(11, MARKER))
    capture.udp(CLIENT, SERVER, 42301, 1701, request)
    capture.udp(SERVER, CLIENT, 1701, 42301, struct.pack('>6H', 0xc802, 12, 17, 0, 1, 2))
    capture.udp(CLIENT, SERVER, 42302, 1701, struct.pack('>HHIHH', 0xc803, 12, 500, 2, 3))
    capture.udp(CLIENT, SERVER, 42906, 1701, tunnel(2, b''))
    capture.udp(CLIENT, SERVER, 42907, 1701, request[:12])
    capture.udp(CLIENT, SERVER, 42301, 1701, struct.pack('>HHH', 2, 17, 2) + lcp)
    capture.udp(CLIENT, SERVER, 42301, 1701, struct.pack('>HHH', 2, 17, 2) + ccp)
    capture.udp(CLIENT, SERVER, 42905, 1701, request[:-1])
    capture.add(CLIENT, SERVER, 115, bytes(4) + tunnel(3, message + avp(61, struct.pack('>I', 500))))


def write_capture(path):
    capture = Capture()
    legacy_ssh(capture)
    google_quic(capture)
    for number, pair in json.loads(FIXTURE.read_text(encoding='ascii')).items():
        packet, reply = map(base64.b64decode, pair)
        capture.udp(CLIENT, SERVER, 42400 + int(number), 443, packet)
        capture.udp(SERVER, CLIENT, 443, 42400 + int(number), reply)
        if number == '27':
            capture.udp(CLIENT, SERVER, 42906, 443, packet[:4] + b'\x1a' + packet[5:])
    sctp(capture)
    rdp_udp(capture)
    tunnels(capture)

    # Include explicit and implicit secure channels, VLAN tagging and a truncated integrity check value.
    addresses = bytes.fromhex('001122334455 66778899aabb')
    frames = [addresses + b'\x08\0' + packet for packet in capture.packets]
    for number in (99, 100):
        frames.append(addresses + bytes.fromhex('8100 0017 88e5 2d00') + struct.pack('>I', number) +
                      bytes.fromhex('66778899aabb0001') + MARKER.ljust(48, b'\0') + bytes(16))
    frames.append(frames[-1][:-1])
    frames.append(addresses + bytes.fromhex('88e5 001e 00000012') + bytes(30 + 16))
    with path.open('wb') as output:
        output.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for index, frame in enumerate(frames):
            output.write(struct.pack('<IIII', 1700000000, index * 1000, len(frame), len(frame)) + frame)


def main():
    output = Path(sys.argv[2]).resolve()
    output.mkdir(parents=True)
    write_capture(output / 'transports.pcap')
    database = output / 'transports.db'
    subprocess.run([str(Path(sys.argv[1]).resolve()), '--replay', str(output / 'transports.pcap'),
                    '--db', str(database)], check=True, timeout=30)
    with sqlite3.connect(database) as db:
        rows = [(port, name, transport, json.loads(fields)) for port, name, transport, fields in
                db.execute('SELECT source_port,tls_name,transport,crypto_json FROM connections')]
        assert not any(db.execute('SELECT capture_lost,queue_lost,storage_lost FROM capture_sessions').fetchone())
        assert all(MARKER.decode() not in line for line in db.iterdump())

    def one(port, name=None, transport=None, field=None):
        matches = [f for p, n, t, f in rows if port == p and (not name or name == n) and
                   (not transport or transport == t) and (not field or field in f)]
        assert len(matches) == 1, (port, name, transport, field, len(matches))
        return matches[0]

    ssh = one(42001, 'SSH 1.x', 'TCP')
    assert ssh['ssh1_selected_cipher'] == '3DES' and ssh['ssh1_selection_offered']
    assert ssh['ssh1_server_rsa_bits'] == 768 and ssh['ssh1_host_rsa_bits'] == 1024
    one(42002, 'SSH 2.0')
    assert all('ssh1_host_rsa_bits' not in f for p, _, _, f in rows if p == 42003)
    for number in (34, 39, 43, 46):
        hello = one(42000 + number, 'Google QUIC', 'UDP')
        assert hello['gquic_version'] == f'Q{number:03}' and hello['gquic_aead_offers'] == 'AESG, CC20'
        assert hello['gquic_key_exchange_offers'] == 'C255'
    retry = one(42044, 'Google QUIC', 'UDP', 'gquic_aead_offers')
    assert retry['gquic_version'] == 'Q043' and retry['gquic_key_exchange_offers'] == 'C255'
    for number in range(27, 35):
        hello = one(42400 + number, 'TLS 1.3', 'QUIC')
        assert hello['quic_draft'] == number and hello['quic_version'] == 0xff000000 | number
        assert 'offered' in hello['smb_quic_evidence']
    assert 'offered' in one(42401, 'TLS 1.3', 'QUIC')['smb_quic_evidence']
    assert 'smb_quic_evidence' not in one(42402, 'TLS 1.3', 'QUIC')

    init = one(42100, 'SCTP', 'SCTP')
    assert init['sctp_hmac_offers'] == ['HMAC-SHA-1', 'HMAC-SHA-256'] and init['sctp_packets'] == 1
    data = one(5000, 'SCTP', 'SCTP')
    assert data['sctp_auth_hmac'] == 'HMAC-SHA-256' and data['sctp_selected_version'] == 'DTLS 1.2'
    assert data['sctp_packets'] == 3 and data['sctp_cookie_ack']
    for port, version in [(42201, 2), (42202, 1), (42203, 3)]:
        rdp = one(port, 'RDP-UDP', 'UDP')
        assert rdp['rdp_udp_transport_version'] == version
        if version == 1:
            assert rdp['rdp_udp_selected_version'] == 'DTLS 1.2'
        else:
            assert rdp['rdp_udp_selected_version'] == 'TLS 1.0' and rdp['rdp_udp_offered_ciphers']

    assert one(42300, 'PPTP', 'TCP')['pptp_start_result'] == 1
    gre = one(0, 'PPTP', 'GRE')
    assert gre['pptp_gre_call_id'] == 77 and gre['ppp_authentication_observed'] == 'PAP'
    assert gre['ppp_authentication_requested'] == 'MS-CHAPv2' and gre['ppp_mppe_key_bits_acknowledged'] == [128]
    control = one(42301, 'L2TP', 'UDP', 'l2tp_message')
    assert control['l2tp_assigned_tunnel_id'] == 17 and control['l2tp_challenge_present']
    ack = one(1701, 'L2TP', 'UDP')
    assert ack['l2tp_message'] == 'ZLB ACK' and ack['l2tp_tunnel_id'] == 17
    ack = one(42302, 'L2TP', 'UDP')
    assert ack['l2tp_message'] == 'ZLB ACK' and ack['l2tp_control_id'] == 500
    assert one(42301, 'L2TP', 'UDP', 'ppp_authentication_requested')['ppp_mppe_stateless_acknowledged']
    assert one(0, 'L2TP', 'IP')['l2tp_assigned_control_id'] == 500
    macsec = one(0, 'MACsec', 'Ethernet', 'macsec_secure_channel_id')
    assert macsec['macsec_encrypted'] and macsec['macsec_vlan_ids'] == [23]
    assert macsec['macsec_packets'] == 2 and macsec['macsec_last_packet_number'] == 100
    assert sum(n == 'MACsec' and not f['macsec_encrypted'] for _, n, _, f in rows) == 1
    assert not any(42900 <= port < 43000 for port, _, _, _ in rows)
    print('Legacy, tunnel and transport protocol checks passed.')


if __name__ == '__main__':
    if sys.argv[1:] == ['--generate']:
        generate_quic()
    else:
        main()
