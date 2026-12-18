"""Exercise replay framing and timestamps against an independently encoded HTTP exchange."""
import argparse
import json
import sqlite3
import struct
import subprocess
from ipaddress import IPv6Address
from pathlib import Path

from NegotiationFixture import Capture


def block(kind, body, endian="<"):
    body += bytes(-len(body) % 4)
    length = len(body) + 12
    return struct.pack(endian + "II", kind, length) + body + struct.pack(endian + "I", length)


def option(code, value, endian="<"):
    return struct.pack(endian + "HH", code, len(value)) + value + bytes(-len(value) % 4)


def section(endian="<", length=-1):
    return block(0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, length), endian)


def interface(endian="<", link=101, resolution=6, offset=0, snaplen=65535):
    return block(1, struct.pack(endian + "HHI", link, 0, snaplen) +
                 option(9, bytes([resolution]), endian) + option(14, struct.pack(endian + "q", offset), endian) +
                 bytes(4), endian)


def packet(data, ticks, endian="<", kind=6, identifier=0, original=None):
    original = len(data) if original is None else original
    fields = (ticks >> 32, ticks & 0xFFFFFFFF, len(data), original)
    header = (struct.pack(endian + "I", original) if kind == 3 else
              struct.pack(endian + "HHIIII", identifier, 0, *fields) if kind == 2 else
              struct.pack(endian + "IIIII", identifier, *fields))
    return block(kind, header + data, endian)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("collector", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True)
    capture = Capture()
    capture.tcp([192, 0, 2, 1], [192, 0, 2, 2], 45000, 80,
                [(True, b"GET / HTTP/1.1\r\nHost: pcapng.test\r\n\r\n"),
                 (False, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")])
    results = []

    def run(name, data, failed=False):
        path = args.output / (name + ".pcapng")
        path.write_bytes(data)
        database = path.with_suffix(".db")
        process = subprocess.run([str(args.collector.resolve()), "--replay", str(path), "--db", str(database),
                                  "--no-process", "--retention-days", "0"], capture_output=True, timeout=20,
                                 creationflags=subprocess.CREATE_NO_WINDOW)
        (args.output / (name + ".stderr")).write_bytes(process.stderr)
        assert process.returncode == int(failed), (name, process.returncode, process.stderr)
        with sqlite3.connect(database) as connection:
            status, stopped = connection.execute("SELECT status,stopped_us FROM capture_sessions").fetchone()
            assert stopped and (status.startswith("failed:") if failed else status == "stopped"), (name, status)
            rows = connection.execute("SELECT first_us,last_us,source_address,destination_address,tls_name,sni,"
                                      "state,detail FROM connections ORDER BY id").fetchall()
            assert connection.execute("PRAGMA quick_check").fetchall() == [("ok",)], name
        results.append(dict(case=name, failed_as_expected=failed, connections=len(rows)))
        return rows

    classic = args.output / "classic.pcap"
    capture.write(classic)
    expected = run("classic", classic.read_bytes())
    assert len(expected) == 1 and expected[0][4] == "HTTP", expected
    # Ethernet captures can declare a four-byte frame check sequence in the link-type field.
    ethernet = bytearray(classic.read_bytes()[:24])
    struct.pack_into("<I", ethernet, 20, 0x24000001)
    for index, data in enumerate(capture.packets):
        frame = bytes(12) + b"\x08\x00" + data + bytes(4)
        ethernet.extend(struct.pack("<IIII", 1791633600, index * 1000, len(frame), len(frame)) + frame)
    assert run("classic-ethernet-fcs", ethernet) == expected
    base = 1791633600
    for endian, label in (("<", "little"), (">", "big")):
        for kind in (2, 6):
            body = interface(endian) + b"".join(packet(data, base * 1000000 + index * 1000, endian, kind)
                                               for index, data in enumerate(capture.packets))
            assert run(f"{label}-{kind}", section(endian, len(body)) + body) == expected

    # Packet Monitor exports full Ethernet records before TCP segmentation fills the IP length.
    marked = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) +
                   option(4, b"Packet Monitor") + bytes(4))
    request = capture.packets[3]
    assert request[40:].startswith(b"GET ")
    ipv4 = b"\x08\x00" + request[:2] + bytes(2) + request[4:]
    ipv6 = (b"\x86\xdd" + struct.pack("!IHBB", 6 << 28, 0, 6, 64) + IPv6Address("2001:db8::1").packed +
            IPv6Address("2001:db8::2").packed + request[20:])
    for label, data in (("ipv4", ipv4), ("ipv6", ipv6)):
        frame = bytes(12) + data
        offload = interface(link=1) + packet(frame, base * 1000000)
        assert run(f"pktmon-offload-{label}", marked + offload)[0][4] == "HTTP"
        assert not run(f"unmarked-offload-{label}", section() + offload)
        assert not run(f"different-section-{label}", marked + section() + offload)
        assert not run(f"short-offload-{label}", marked + interface(link=1) +
                       packet(frame, base * 1000000, original=len(frame) + 1))
        assert not run(f"raw-offload-{label}", marked + interface() + packet(frame[14:], base * 1000000))

    # Mix interface types and resolutions within a section, including an unused unsupported interface.
    body = interface(link=999) + interface(resolution=9, offset=-3) + interface(link=1, resolution=0x80 | 10)
    for index, data in enumerate(capture.packets):
        ethernet = bytes(12) + b"\x08\x00" + data
        body += packet(ethernet if index % 2 else data,
                       (base * 1024 + index * 1024) if index % 2 else (base + 3 + index) * 1000000000,
                       identifier=2 if index % 2 else 1)
    mixed = run("mixed-interfaces", section() + body)
    assert mixed[0][:2] == (base * 1000000, (base + len(capture.packets) - 1) * 1000000), mixed

    # Timestamp conversions remain exact across resolutions, offsets, and the full unsigned tick range.
    for resolution, ticks, offset in ((9, base * 1000000000 + 123456789, -5), (3, base * 1000 + 123, 5),
                                      (0x80 | 20, base * 1048576 + 123456, -1),
                                      (0x80 | 64, 0xFFFFFFFFFFFFFFFF, 0), (127, 0xFFFFFFFFFFFFFFFF, 0),
                                      (0x80 | 127, 0xFFFFFFFFFFFFFFFF, 0)):
        wanted = ticks * 1000000 // ((1 << (resolution & 127)) if resolution & 128 else 10 ** resolution)
        wanted += offset * 1000000
        data = section() + interface(resolution=resolution, offset=offset)
        data += b"".join(packet(item, ticks) for item in capture.packets)
        rows = run(f"resolution-{resolution}", data)
        assert rows[0][:2] == (wanted, wanted), (resolution, rows)

    simple = section() + interface(snaplen=0, offset=0x7FFFFFFFFFFFFFFF)
    simple += b"".join(packet(data, 0, kind=3) for data in capture.packets)
    rows = run("simple", simple)
    assert rows[0][:2] == (0, 0) and rows[0][2:] == expected[0][2:], rows
    sections = b"".join(section(endian) + interface(endian) + b"".join(
        packet(data, base * 1000000 + index * 1000, endian) for index, data in enumerate(capture.packets))
        for endian in ("<", ">"))
    assert run("multiple-sections", sections) == expected * 2
    prefix = section() + interface()
    good = prefix + b"".join(packet(data, base * 1000000 + index * 1000)
                             for index, data in enumerate(capture.packets))
    assert run("unknown-blocks", section() + block(0xBAD, b"ignored") + good[28:] + block(4, b"names")) == expected
    assert not run("empty", section())
    # A snap length may truncate packet data, while its padded bytes remain outside the network decoder.
    assert not run("snaplen", section() + interface(snaplen=1) + packet(b"\x45", 0, kind=3, original=40))
    failures = {
        "partial-header": good + b"\x01",
        "partial-body": good[:-6],
        "bad-trailer": good[:-4] + bytes(4),
        "unaligned": prefix + struct.pack("<II", 6, 13) + bytes(5),
        "undefined-interface": prefix + packet(capture.packets[0], 0, identifier=1),
        "bad-original": prefix + packet(capture.packets[0], 0, original=1),
        "bad-snaplen": section() + interface(snaplen=1) + packet(capture.packets[0], 0),
        "unsupported-link": section() + interface(link=999) + packet(capture.packets[0], 0),
        "bad-option": section() + block(1, struct.pack("<HHIHH", 101, 0, 65535, 9, 8)),
        "bad-resolution-option": section() + block(1, struct.pack("<HHI", 101, 0, 65535) + option(9, b"12")),
        "bad-section-length": section(length=0) + interface(),
        "short-section": section(length=100),
        "short-interface": section() + block(1, bytes(4)),
        "short-packet": prefix + block(6, bytes(16)),
        "timestamp-overflow": section() + interface(resolution=0) + packet(capture.packets[0], 0xFFFFFFFFFFFFFFFF),
        "past-calendar": section() + interface(offset=-62135596801) + packet(capture.packets[0], 0),
        "future-calendar": prefix + packet(capture.packets[0], 253402300800000000),
        "binary-overflow": section() + interface(resolution=128) + packet(capture.packets[0], 0xFFFFFFFFFFFFFFFF),
        "offset-overflow": section() + interface(offset=0x7FFFFFFFFFFFFFFF) + packet(capture.packets[0], 0),
    }
    for name, data in failures.items():
        run(name, data, failed=True)
    (args.output / "results.json").write_text(json.dumps(dict(result="passed", checks=results), indent=2) + "\n")
    print(f"All {len(results)} PCAP/PCAPNG replay checks passed.")


if __name__ == "__main__":
    main()
