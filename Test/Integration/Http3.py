import argparse
import base64
import io
import json
import sqlite3
import ssl
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True

from HttpSpy import pcap as write_pcap
import Pcapng
from test_helpers import udp_packet

FIXTURE = Path(__file__).resolve().parents[1] / 'Fixtures' / 'http3.json'
RESUMPTION = FIXTURE.with_name('http3-resumption.json')
IDENTITY = Path(__file__).resolve().parents[1] / 'Fixtures' / 'HttpSpyServer.pem'


def generate():
    from aioquic.buffer import Buffer
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    import aioquic.quic.crypto as crypto
    from aioquic.quic.events import HandshakeCompleted
    from aioquic.quic.packet import pull_quic_header, encode_quic_retry
    from aioquic.tls import CipherSuite

    # Ensure both fixture endpoints use the version-specific key-update labels from RFC 9369.
    original_update = crypto.next_key_phase

    def update(context):
        if context.version == 1:
            return original_update(context)
        algorithm = crypto.cipher_suite_hash(context.cipher_suite)
        result = crypto.CryptoContext(key_phase=int(not context.key_phase))
        result.setup(cipher_suite=context.cipher_suite, version=context.version,
            secret=crypto.hkdf_expand_label(algorithm, context.secret, b'quicv2 ku', b'', algorithm.digest_size))
        return result

    crypto.next_key_phase = update

    cases = []
    scenarios = [(version, suite, False, 8) for version in (1, 0x6b3343cf)
                 for suite in (CipherSuite.AES_128_GCM_SHA256, CipherSuite.AES_256_GCM_SHA384,
                               CipherSuite.CHACHA20_POLY1305_SHA256)]
    scenarios += [(1, CipherSuite.AES_128_GCM_SHA256, True, 8),
                  (0x6b3343cf, CipherSuite.CHACHA20_POLY1305_SHA256, True, 8),
                  (1, CipherSuite.AES_128_GCM_SHA256, False, 0)]
    for version, suite, retry, cid_length in scenarios:
        secrets = io.StringIO()
        config = QuicConfiguration(is_client=True, alpn_protocols=['h3'], server_name='http3.test',
            verify_mode=ssl.CERT_NONE, supported_versions=[version], original_version=version,
            cipher_suites=[suite], secrets_log_file=secrets, connection_id_length=cid_length)
        client = QuicConnection(configuration=config)
        if not cid_length:
            # A zero-length CID endpoint must not issue NEW_CONNECTION_ID frames.
            client._replenish_connection_ids = lambda: None
        now = [0.0]
        client.connect(('10.20.0.2', 443), now=now[0])
        first = client.datagrams_to_send(now=now[0])
        header = pull_quic_header(Buffer(data=first[0][0]), host_cid_length=8)
        records = [[True, base64.b64encode(data).decode()] for data, _ in first]
        retry_id = b'retrycid' if retry else None
        if retry:
            data = encode_quic_retry(version=version, source_cid=retry_id, destination_cid=header.source_cid,
                original_destination_cid=header.destination_cid, retry_token=b'address-token')
            records.append([False, base64.b64encode(data).decode()])
            client.receive_datagram(data, ('10.20.0.2', 443), now=now[0] + 0.001)
            first = client.datagrams_to_send(now=now[0] + 0.002)
            records.extend([True, base64.b64encode(data).decode()] for data, _ in first)
        config = QuicConfiguration(is_client=False, alpn_protocols=['h3'], supported_versions=[version],
            cipher_suites=[suite], secrets_log_file=secrets, connection_id_length=cid_length)
        config.load_cert_chain(IDENTITY, IDENTITY)
        server = QuicConnection(configuration=config, original_destination_connection_id=header.destination_cid,
            retry_source_connection_id=retry_id)
        if not cid_length:
            server._replenish_connection_ids = lambda: None
        http = [H3Connection(client), H3Connection(server)]
        completed, replies = [False, False], []
        bodies = {}
        for data, _ in first:
            server.receive_datagram(data, ('10.20.0.1', 52000), now=now[0] + 0.003)

        def pump(steps=80):
            for step in range(steps):
                now[0] += 0.005
                for side, source, target, address in ((1, server, client, ('10.20.0.2', 443)),
                                                      (0, client, server, ('10.20.0.1', 52000))):
                    for data, _ in source.datagrams_to_send(now=now[0]):
                        records.append([side == 0, base64.b64encode(data).decode()])
                        target.receive_datagram(data, address, now=now[0])
                    while (event := source.next_event()) is not None:
                        if isinstance(event, HandshakeCompleted):
                            completed[side] = True
                        for item in http[side].handle_event(event):
                            if side == 1 and isinstance(item, (HeadersReceived, DataReceived)):
                                bodies.setdefault(item.stream_id, bytearray())
                                if isinstance(item, DataReceived):
                                    bodies[item.stream_id].extend(item.data)
                                if item.stream_ended:
                                    http[1].send_headers(item.stream_id, [(b':status', b'200'),
                                        (b'content-type', b'text/plain'), (b'set-cookie', b'sid=private'),
                                        (b'x-repeated', b'a value reused across streams')])
                                    http[1].send_data(item.stream_id, b'response:' + bytes(bodies[item.stream_id]),
                                        end_stream=False)
                                    http[1].send_headers(item.stream_id, [(b'x-trailer', b'done')], end_stream=True)
                            elif side == 0 and isinstance(item, (HeadersReceived, DataReceived)) and item.stream_ended:
                                replies.append(item.stream_id)
                    timer = source.get_timer()
                    if timer is not None and now[0] >= timer:
                        source.handle_timer(now=now[0])

        pump()
        assert all(completed), 'Real QUIC handshake failed'
        application_start = len(records)
        body_size = 300000 if (version, suite, retry, cid_length) == (1, 0x1301, False, 8) else 20000
        for index in range(6):
            if index == 2 and cid_length:
                client.change_connection_id()
            if index == 3:
                client.request_key_update()
            stream = client.get_next_available_stream_id()
            http[0].send_headers(stream, [(b':method', b'POST'), (b':scheme', b'https'),
                (b':authority', b'http3.test'), (b':path', f'/request/{index}'.encode()),
                (b'authorization', b'Bearer secret'), (b'cookie', b'private=yes'),
                (b'x-repeated', b'a value reused across streams')])
            http[0].send_data(stream, b'body-' + str(index).encode() + b'x' * (body_size if index == 5 else 32),
                end_stream=True)
            pump()
        assert len(replies) == 6, replies
        client.close()
        pump(5)
        cases.append(dict(version=version, cipher=int(suite), retry=retry, cid_length=cid_length,
                          body_size=body_size, packets=records,
                          application_start=application_start, secrets=secrets.getvalue()))
    FIXTURE.write_text(json.dumps(cases, separators=(',', ':')) + '\n', encoding='utf-8')


def generate_resumption():
    from aioquic.buffer import Buffer, encode_uint_var
    from aioquic.h3.connection import FrameType, H3Connection, StreamType, encode_frame
    from aioquic.h3.events import HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    from aioquic.quic.events import HandshakeCompleted
    from aioquic.quic.packet import pull_quic_header

    def headers(path):
        return [(b':method', b'GET'), (b':scheme', b'https'), (b':authority', b'http3.test'), (b':path', path),
                (b'authorization', b'Bearer fixture')]

    cases = []
    for version in (1, 0x6b3343cf):
        tickets, saved = [], {}
        for mode in ('prime', 'accepted', 'rejected'):
            secrets, records, accepted = io.StringIO(), [], []
            common = dict(alpn_protocols=['h3'], supported_versions=[version], secrets_log_file=secrets)
            client = QuicConnection(configuration=QuicConfiguration(is_client=True, server_name='http3.test',
                verify_mode=ssl.CERT_NONE, session_ticket=tickets[0] if tickets else None, **common),
                session_ticket_handler=tickets.append)
            config = QuicConfiguration(is_client=False, **common)
            config.load_cert_chain(IDENTITY, IDENTITY)
            addresses = [('10.20.0.1', 52000), ('10.20.0.2', 443)]
            now = 0.0
            client.connect(addresses[1], now=now)
            outgoing = H3Connection(client)
            if mode != 'prime':
                outgoing.send_headers(0, headers(b'/early'), end_stream=True)
            first = client.datagrams_to_send(now=now)
            initial = pull_quic_header(Buffer(data=first[0][0]), host_cid_length=8)
            server = QuicConnection(configuration=config, original_destination_connection_id=initial.destination_cid,
                session_ticket_fetcher=saved.get if mode == 'accepted' else None,
                session_ticket_handler=lambda ticket: saved.update({ticket.ticket: ticket}))
            incoming = H3Connection(server)
            for data, _ in first:
                records.append([True, base64.b64encode(data).decode()])
                server.receive_datagram(data, addresses[0], now=now)

            def pump():
                nonlocal now
                for _ in range(30):
                    now += 0.01
                    for i, (sender, receiver, http) in enumerate(((client, server, outgoing),
                                                                (server, client, incoming))):
                        while (event := sender.next_event()) is not None:
                            if isinstance(event, HandshakeCompleted):
                                accepted.append(event.early_data_accepted)
                            for item in http.handle_event(event):
                                if i and isinstance(item, HeadersReceived) and item.stream_ended:
                                    if dict(item.headers)[b':path'] != b'/parent':
                                        incoming.send_headers(item.stream_id, [(b':status', b'200')], end_stream=True)
                        for data, _ in sender.datagrams_to_send(now=now):
                            records.append([i == 0, base64.b64encode(data).decode()])
                            receiver.receive_datagram(data, addresses[i], now=now)
                        timer = sender.get_timer()
                        if timer is not None and timer <= now:
                            sender.handle_timer(now=now)

            pump()
            assert accepted == [mode == 'accepted'] * 2, (mode, accepted)
            if mode == 'prime':
                assert tickets and tickets[0].ticket in saved
                continue
            parent = client.get_next_available_stream_id()
            outgoing.send_headers(parent, headers(b'/parent'), end_stream=True)
            pump()

            # Finish the pushed response before its promise arrives on the independent parent stream.
            pushed = incoming._create_uni_stream(StreamType.PUSH, push_id=0)
            server.send_stream_data(pushed, encode_uint_var(0))
            incoming.send_headers(pushed, [(b':status', b'200'), (b'set-cookie', b'private')])
            incoming.send_data(pushed, b'pushed content', end_stream=True)
            pump()
            def promise(path, push_id):
                block = incoming._encode_headers(parent, headers(path))
                server.send_stream_data(parent, encode_frame(FrameType.PUSH_PROMISE, encode_uint_var(push_id) + block))

            promise(b'/pushed', 0)
            promise(b'/pushed', 0)
            pump()
            before_promise = len(records)
            promise(b'/canceled', 1)
            pump()
            before_cancel = len(records)
            server.send_stream_data(incoming._local_control_stream_id,
                encode_frame(FrameType.CANCEL_PUSH, encode_uint_var(1)))
            pump()
            if version != 1:
                # Independent streams can deliver the cancellation before the promise.
                records[before_promise:] = records[before_cancel:] + records[before_promise:before_cancel]
            incoming.send_headers(parent, [(b':status', b'204')], end_stream=True)
            pump()
            client.close()
            pump()
            cases.append(dict(accepted=mode == 'accepted', version=version,
                              packets=records, secrets=secrets.getvalue()))
    RESUMPTION.write_text(json.dumps(cases, separators=(',', ':')) + '\n', encoding='utf-8')


def replay(collector, output, name, records, secrets=None, extra=(), pcapng=False):
    capture = output / (name + ('.pcapng' if pcapng else '.pcap'))
    if pcapng:
        capture.write_bytes(Pcapng.section() + Pcapng.interface() +
                            b''.join(Pcapng.packet(data, timestamp) for timestamp, data in records))
    else:
        write_pcap(capture, records)
    database = output / (name + '.db')
    for directory in (output, output / 'HttpSpy'):
        for suffix in ('', '-wal', '-shm'):
            (directory / (database.name + suffix)).unlink(missing_ok=True)
    command = [str(collector), '--replay', str(capture), '--db', str(database), '--httpspy', '--no-process']
    if secrets is not None:
        keylog = output / (name + '.keys')
        keylog.write_text(secrets)
        command += ['--keylog', str(keylog)]
    command += list(extra)
    result = subprocess.run(command, capture_output=True, text=True, timeout=60,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    assert result.returncode == 0, result.stdout + result.stderr
    (output / (name + '.log')).write_text(result.stdout + result.stderr)
    with sqlite3.connect(output / 'HttpSpy' / database.name) as db:
        db.row_factory = sqlite3.Row
        rows = [dict(row) for row in db.execute('SELECT * FROM exchanges ORDER BY client_port,sequence')]
        session = dict(db.execute('SELECT * FROM sessions').fetchone())
    return rows, session


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--collector', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--generate', action='store_true')
    args = parser.parse_args()
    if args.generate:
        generate()
        generate_resumption()
    cases = json.loads(FIXTURE.read_text())
    args.output.mkdir(parents=True, exist_ok=True)
    records, secrets = [], ''
    started = time.time_ns() // 1000
    for index, case in enumerate(cases):
        secrets += case['secrets']
        for number, (client, data) in enumerate(case['packets']):
            wire = udp_packet(base64.b64decode(data), client, 52000 + index, ipv6=bool(index % 2))
            records.append((started + index * 10000000 + number * 1000, wire))
    rows, session = replay(args.collector, args.output, 'http3', records, secrets)
    assert len(rows) == len(cases) * 6, [(r['client_port'], r['target'], r['state'], r['note']) for r in rows]
    for row in rows:
        index = int(row['target'].rsplit('/', 1)[1])
        size = cases[row['client_port'] - 52000]['body_size'] if index == 5 else 32
        body = b'body-' + str(index).encode() + b'x' * size
        assert (row['version'], row['transport'], row['scheme'], row['host'], row['status'], row['state']) == \
            ('HTTP/3', 'QUIC', 'https', 'http3.test', 200, 'complete'), row
        assert bytes(row['request_body']) == body[:65536] and \
            bytes(row['response_body']) == (b'response:' + body)[:65536], row
        assert row['request_bytes'] == len(body) and row['response_bytes'] == len(body) + 9, row
        assert 'secret' not in row['request_headers'] and 'private' not in row['request_headers'], row
        assert 'private' not in row['response_headers'] and 'x-trailer: done' in row['response_headers'], row
    assert session['failed'] == session['missing_secrets'] == 0 and session['decoded_flows'] == len(cases), session
    imported, _ = replay(args.collector, args.output, 'pcapng', records, secrets, pcapng=True)
    for actual, expected in zip(imported, rows, strict=True):
        for field in ('method', 'target', 'request_headers', 'response_headers', 'request_body', 'response_body',
                      'started_us', 'request_end_us', 'response_start_us', 'ended_us', 'state'):
            assert actual[field] == expected[field], (field, actual, expected)
    missing, missing_session = replay(args.collector, args.output, 'missing', records)
    assert len(missing) == len(cases) and all(row['state'] == 'encrypted' for row in missing), missing
    assert missing_session['missing_secrets'] == len(cases), missing_session
    limited, _ = replay(args.collector, args.output, 'limited', records, secrets,
                        ('--httpspy-body-kb', '1', '--httpspy-credentials'))
    assert len(limited) == len(rows)
    for row in limited:
        assert 'Bearer secret' in row['request_headers'] and 'private=yes' in row['request_headers'], row
        assert len(row['response_body']) <= 1024 and len(row['request_body']) <= 1024, row
    resumed = json.loads(RESUMPTION.read_text())
    assert {(c['version'], c['accepted']) for c in resumed} == {
        (version, accepted) for version in (1, 0x6b3343cf) for accepted in (False, True)}
    for index, case in enumerate(resumed):
        packets = [(started + i * 1000, udp_packet(base64.b64decode(data), client, 52100 + index))
                   for i, (client, data) in enumerate(case['packets'])]
        decoded, stats = replay(args.collector, args.output, f'resumed-{index}', packets, case['secrets'])
        with sqlite3.connect(args.output / f'resumed-{index}.db') as db:
            decisions = [json.loads(row[0])['early_data_accepted']
                         for row in db.execute('SELECT crypto_json FROM connections')]
            assert decisions == ['Accepted' if case['accepted'] else 'Rejected'], decisions
        paths = {row['target']: row for row in decoded}
        assert len(paths) == len(decoded) and stats['failed'] == 0, [(r['target'], r['note']) for r in decoded]
        assert paths['/parent']['status'] == 204 and paths['/parent']['state'] == 'complete', paths
        pushed = paths['/pushed']
        assert (pushed['status'], pushed['state'], pushed['response_body']) == (200, 'complete', b'pushed content')
        assert 'server push' in pushed['note'] and 'fixture' not in pushed['request_headers']
        assert 'private' not in pushed['response_headers']
        canceled = paths['/canceled']
        assert canceled['state'] == 'partial' and 'canceled' in canceled['note'], canceled
        early = paths['/early']
        assert early['state'] == 'complete' and ('accepted QUIC 0-RTT' in early['note']) == case['accepted'], early
        if case['accepted']:
            without = '\n'.join(line for line in case['secrets'].splitlines() if 'EARLY_TRAFFIC' not in line)
            subset, _ = replay(args.collector, args.output, f'no-early-key-{index}', packets, without)
            assert '/pushed' in {row['target'] for row in subset} and all(row['target'] != '/early' for row in subset)
    report = dict(exchanges=len(rows), cases=len(cases), resumption_cases=len(resumed), session=session)
    (args.output / 'results.json').write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
