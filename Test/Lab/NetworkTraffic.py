import argparse
import json
import random
import socket
import struct
import time


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    value = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return (~value) & 65535


def fragmented_hello(source, destination):
    ipv6 = ":" in source
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    addresses = [socket.inet_pton(family, address.split("%")[0]) for address in (source, destination)]
    name = b"fragmented.ipv6.network.lab" if ipv6 else b"fragmented.ipv4.network.lab"
    names = b"\0" + struct.pack("!H", len(name)) + name
    sni = struct.pack("!H", len(names)) + names
    extensions = struct.pack("!HH", 0, len(sni)) + sni
    body = b"\xfe\xfd" + b"B" * 32 + b"\0\0\0\2\xc0\x2f\1\0" + struct.pack("!H", len(extensions)) + extensions
    handshake = b"\1" + len(body).to_bytes(3, "big") + b"\0\0\0\0\0" + len(body).to_bytes(3, "big") + body
    record = b"\x16\xfe\xfd" + b"\0" * 8 + struct.pack("!H", len(handshake)) + handshake
    datagram = struct.pack("!HHHH", 33400, 24629, len(record) + 8, 0) + record
    if ipv6:
        pseudo = b"".join(addresses) + struct.pack("!I3xB", len(datagram), 17)
        datagram = datagram[:6] + struct.pack("!H", checksum(pseudo + datagram) or 65535) + datagram[8:]
    packets = []
    identity = random.randrange(1, 65535)
    for offset in range(0, len(datagram), 24):
        payload = datagram[offset:offset + 24]
        more = offset + 24 < len(datagram)
        if ipv6:
            ip = struct.pack("!IHBB16s16s", 6 << 28, len(payload) + 8, 44, 64, *addresses)
            ip += struct.pack("!BBHI", 17, 0, offset | int(more), identity)
        else:
            flags = offset // 8 | (0x2000 if more else 0)
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, len(payload) + 20, identity, flags, 64, 17, 0, *addresses)
            ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        packets.append(ip + payload)
    with socket.socket(family, socket.SOCK_RAW, socket.IPPROTO_UDP if ipv6 else socket.IPPROTO_RAW) as raw:
        # Winsock's IPV6_HDRINCL is 2; Python does not expose it on every Windows distribution.
        raw.setsockopt(socket.IPPROTO_IPV6 if ipv6 else socket.IPPROTO_IP,
                       getattr(socket, "IPV6_HDRINCL", 2) if ipv6 else socket.IP_HDRINCL, 1)
        order = list(reversed(packets))
        # IPv6 rejects overlapping fragments, including exact duplicates that IPv4 can accept.
        if not ipv6:
            order.insert(1, order[0])
        for packet in order:
            raw.sendto(packet, (destination, 0))
            time.sleep(0.03)
    print(json.dumps({"fragments_sent": len(order), "sni": name.decode()}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True)
    parser.add_argument("--destination", required=True)
    args = parser.parse_args()
    fragmented_hello(args.source, args.destination)
