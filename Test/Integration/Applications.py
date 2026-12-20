"""Replay application negotiations and check only public evidence survives."""
import json
import sqlite3
import struct
import subprocess
import sys
from pathlib import Path

from NegotiationFixture import Capture, tls_client_hello, tls_record, tls_server_hello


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

    # DNS question names and RADIUS identities are deliberately absent from the emitted metadata.
    question = struct.pack('!6H', 42, 256, 1, 0, 0, 0) + b'\x0eprivate-marker\x00\x00\x01\x00\x01'
    capture.udp(client, server, 41100, 53, question)
    capture.tcp(client, server, 41101, 53, [(True, struct.pack('!H', len(question)) + question)])
    capture.tcp(client, server, 41102, 853, [(True, hello), (False, reply)])
    eap = struct.pack('!BBHBB', 1, 8, 6 + len(reply), 13, 0) + reply
    attributes = b'\x01\x10private-marker' + b'O\x06' + eap[:4] + bytes([79, len(eap) - 2]) + eap[4:]
    attributes += b'\x50\x12' + bytes(16)
    radius = struct.pack('!BBH', 11, 8, 20 + len(attributes)) + bytes(16) + attributes
    capture.udp(server, client, 1812, 41103, radius)
    capture.udp(server, client, 1812, 41104, radius[:-1])
    capture.udp(client, server, 41105, 53, question[:-1])

    # Split the startup frame before its length is known and include a private value in each payload.
    marker = b'private-marker'
    redis = b'*2\r\n$4\r\nAUTH\r\n$14\r\n' + marker + b'\r\n'
    mqtt = b'\x00\x04MQTT\x04\xc2\x00\x3c\x00\x01a\x00\x01b\x00\x0e' + marker
    mqtt = bytes([16, len(mqtt)]) + mqtt
    bson = b'\x10hello\0\x01\0\0\0\x02client\0' + struct.pack('<I', len(marker) + 1) + marker + b'\0\0'
    mongo = struct.pack('<IIIIIBI', 25 + len(bson), 1, 0, 2013, 0, 0, 4 + len(bson)) + bson
    amqp = b'AMQP\x02\x01\x00\x00'
    for index, (port, frame) in enumerate([(6379, redis), (1883, mqtt), (27017, mongo), (5672, amqp)]):
        capture.tcp(client, server, 41200 + index, port, [(True, frame[:3]), (True, frame[3:])])
        capture.tcp(client, server, 41210 + index, port, [(True, frame[:-1])])
    capture.tcp(client, server, 41220, 5672, [(True, amqp), (False, amqp), (True, hello), (False, reply)])
    capture.tcp(client, server, 41221, 8883, [(True, hello), (False, reply)])

    # Multiple protocol offers on a nonstandard port must not be promoted to selections.
    def alpn(record, *names):
        names = b''.join(bytes([len(name)]) + name for name in names)
        extension = struct.pack('!HHH', 16, len(names) + 2, len(names)) + names
        body = record[9:] + struct.pack('!H', len(extension)) + extension
        return tls_record(22, record[5:6] + len(body).to_bytes(3, 'big') + body)

    capture.tcp(client, server, 41222, 4443, [(True, alpn(hello, b'h2', b'mqtt', b'amqp', b'dot-test')),
                                            (False, alpn(reply, b'amqp'))])
    capture.tcp(client, server, 41223, 4443, [(True, alpn(hello, b'h2', b'dot')), (False, alpn(reply, b'dot'))])
    capture.tcp(client, server, 41224, 4443, [(True, alpn(hello, b'h2', b'dot'))])

    # XMPP streams use XML tags without line breaks. Require a matching request before accepting a reply.
    stream = b"<stream:stream xmlns:stream='http://etherx.jabber.org/streams' id='private-marker'>"
    namespace = b" xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"
    request = b'<starttls' + namespace
    capture.tcp(client, server, 41240, 5222, [(True, stream), (False, stream + b'<stream:features>' +
                request + b'</stream:features>'), (True, request[:9]), (True, request[9:]),
                (False, b'<proceed' + namespace), (True, hello), (False, reply)])
    capture.tcp(client, server, 41241, 5269, [(True, stream + request), (False, stream + b'<failure' + namespace)])
    capture.tcp(client, server, 41242, 5222, [(True, stream + b"<starttls xmlns='other'/>"),
                                            (False, stream + b'<proceed' + namespace)])

    # ICE and TURN share STUN framing. Do not journal usernames, transaction IDs or relayed media.
    def stun(method, attributes):
        return struct.pack('!HHI', method, len(attributes), 0x2112a442) + bytes(12) + attributes

    username = struct.pack('!HH', 6, len(marker)) + marker + b'\0\0'
    binding = username + struct.pack('!HHQ', 0x802a, 8, 1) + struct.pack('!HH', 8, 20) + bytes(20)
    capture.udp(client, server, 41250, 45001, stun(1, binding))
    capture.udp(server, client, 3478, 41251, stun(0x103, username))
    capture.udp(client, server, 41252, 3478, stun(3, binding[:-4]))
    capture.udp(client, server, 41253, 3478, stun(0x16, username))

    # SNMP security levels belong to individual messages. A privacy bit alone is invalid.
    def element(tag, value):
        return bytes([tag, len(value)]) + value

    def snmp(flags):
        header = bytes.fromhex('020101020205dc0401') + bytes([flags]) + bytes.fromhex('020103')
        return element(0x30, b'\x02\x01\x03' + element(0x30, header) + element(4, marker) + element(4, marker))

    capture.udp(client, server, 41230, 161, snmp(7))
    capture.udp(client, server, 41231, 161, snmp(6))
    capture.udp(client, server, 41232, 161, snmp(7)[:-1])

    # An EAP-TLS flight can include a complete ServerHello before the remaining certificate fragments.
    flight = struct.pack('!BBHBBI', 1, 9, 10 + len(reply), 13, 0xc0, len(reply) + 800) + reply
    for port, part in [(41233, flight), (41234, flight[:-1])]:
        capture.udp(server, client, 1812, port,
                    struct.pack('!BBH', 11, 9, 22 + len(part)) + bytes(16) + bytes([79, len(part) + 2]) + part)

    # Kafka negotiation may span multiple requests. Omit client IDs and stop before authentication data.
    def kafka(api, version, payload):
        header = struct.pack('!HHIH', api, version, 1, len(marker)) + marker
        return struct.pack('!I', len(header) + len(payload)) + header + payload

    versions = kafka(18, 3, b'\0\x04lib\x021\0')
    sasl = kafka(17, 1, b'\0\x05PLAIN')
    capture.tcp(client, server, 41225, 9092, [(True, versions[:3]), (True, versions[3:] + sasl[:5]),
                                            (True, sasl[5:] + kafka(36, 1, marker))])
    capture.tcp(client, server, 41226, 9092, [(True, kafka(17, 1, b'\0\x09PLAIN'))])
    capture.tcp(client, server, 41227, 9093, [(True, hello), (False, reply)])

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
        for port in (41100, 41101):
            assert rows[port][0] == 'DNS' and rows[port][1]['dns_question_type'] == 1, rows[port]
        assert rows[41102][1]['dns_transport'] == 'Possible DoT (port only)'
        assert rows[41103][0] == 'RADIUS' and rows[41103][1]['eap_tls_selected_version'] == 'TLS 1.0'
        assert 41104 not in rows and 41105 not in rows
        for index, protocol in enumerate(['Redis', 'MQTT', 'MongoDB', 'AMQP']):
            assert rows[41200 + index][0] == protocol and 41210 + index not in rows
        assert rows[41200][1]['redis_auth_observed'] and rows[41201][1]['mqtt_password_field_observed']
        assert rows[41202][1]['mongodb_command'] == 'hello'
        assert rows[41220][0] == 'TLS 1.0' and rows[41220][1]['amqp_server_layer'] == 'TLS'
        assert rows[41221][1]['mqtt_tls_evidence'] == 'Possible MQTT (port only)'
        assert rows[41222][1]['mqtt_tls_evidence'] == 'ALPN offered'
        assert rows[41222][1]['amqp_tls_evidence'] == 'ALPN selected' and 'dns_transport' not in rows[41222][1]
        assert rows[41223][1]['dns_transport'] == 'DoT selected'
        assert rows[41224][1]['dns_transport'] == 'DoT offered'
        assert rows[41225][0] == 'Kafka' and rows[41225][1]['kafka_api_versions_request'] == 3
        assert rows[41225][1]['kafka_sasl_requested'] == 'PLAIN'
        assert 41226 not in rows and rows[41227][0] == 'TLS 1.0'
        assert rows[41230][0] == 'SNMP' and rows[41230][1]['snmp_security_level'] == 'authPriv'
        assert 41231 not in rows and 41232 not in rows
        assert rows[41233][1]['eap_tls_more_fragments'] and 'eap_tls_selected_version' in rows[41233][1]
        assert 41234 not in rows
        assert rows[41240][0] == 'TLS 1.0' and rows[41240][1]['starttls_protocol'] == 'XMPP'
        assert rows[41240][1]['starttls_result'] == 'Accepted' and rows[41240][1]['starttls_advertised']
        assert rows[41241][0] == 'XMPP' and rows[41241][1]['starttls_result'] == 'Rejected'
        assert 41242 not in rows
        assert rows[41250][0] == 'STUN' and rows[41250][1]['stun_ice_role'] == 'Controlling'
        assert rows[41250][1]['stun_integrity_sha1_present']
        assert rows[41251][0] == 'TURN' and rows[41251][1]['turn_method'] == 'Allocate'
        assert 41252 not in rows and 41253 not in rows
        assert 'private-marker' not in json.dumps(rows)
        print(f'Application replay verified {len(rows)} observations.')


if __name__ == '__main__':
    main()
