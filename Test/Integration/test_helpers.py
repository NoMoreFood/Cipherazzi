import ipaddress
import socket
import struct


def listener(timeout=30):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(timeout)
    return server


def udp_packet(data, client, port, ipv6=False):
    client_ip, server_ip = ("fd00::1", "fd00::2") if ipv6 else ("10.20.0.1", "10.20.0.2")
    source, target = (client_ip, server_ip) if client else (server_ip, client_ip)
    addresses = (ipaddress.ip_address(source).packed, ipaddress.ip_address(target).packed)
    udp = struct.pack("!HHHH", port if client else 443, 443 if client else port, len(data) + 8, 0) + data
    if ipv6:
        return struct.pack("!IHBB16s16s", 6 << 28, len(udp), 17, 64, *addresses) + udp
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, len(udp) + 20, 0, 0x4000, 64, 17, 0, *addresses) + udp


def write_pcap(path, packets):
    with open(path, "wb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        for timestamp, data in packets:
            seconds, micros = divmod(timestamp, 1_000_000)
            output.write(struct.pack("<IIII", seconds, micros, len(data), len(data)))
            output.write(data)
