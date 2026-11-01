import argparse
import json
import sqlite3
from pathlib import Path


def verify(directory, extended=False):
    with sqlite3.connect(directory / "capture.db") as database:
        rows = database.execute("SELECT sni,tls_name,cipher_name,group_name,state,"
                                "json_extract(crypto_json,'$.dtls_cookie_exchange') FROM connections "
                                "WHERE sni LIKE '%.network.lab'").fetchall()
        sessions = database.execute("SELECT packets,observations,capture_lost,queue_lost,malformed,fragments,"
                                    "reassembly_limit,storage_lost FROM capture_sessions").fetchall()
        assert database.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    by_name = {row[0]: row for row in rows}
    expected = ({"dtls1_3.network.lab", "fragmented.ipv6.network.lab"} if extended else
                {"dtls1.network.lab", "dtls1_2.network.lab"}) | {"fragmented.ipv4.network.lab"}
    assert set(by_name) == expected, by_name
    for name, version in ([] if extended else
                          [("dtls1.network.lab", "DTLS 1.0"), ("dtls1_2.network.lab", "DTLS 1.2")]):
        row = by_name[name]
        assert row[1] == version and row[2] and row[4] == "hellos_observed" and row[5], row
        assert "CONNECTION ESTABLISHED" in (directory / (name.split(".")[0] + ".client.err")).read_text()
    assert by_name["fragmented.ipv4.network.lab"][4] == "client_hello_only"
    if extended:
        row = by_name["dtls1_3.network.lab"]
        assert row[1] == "DTLS 1.3" and row[2] and row[4] == "hellos_observed", row
        assert "SSL version is DTLSv1.3" in (directory / "dtls1_3.client.out").read_text()
        assert "I hear you fa shizzle!" in (directory / "dtls1_3.client.out").read_text()
        assert by_name["fragmented.ipv6.network.lab"][4] == "client_hello_only"
    assert all(session[index] == 0 for session in sessions for index in [2, 3, 4, 6, 7]), sessions
    assert sessions[0][5] >= 4, sessions
    result = {"real_dtls10": not extended, "real_dtls12": not extended, "ipv4_fragments_live": True,
              "real_dtls13": extended, "ipv6_fragments_live": extended,
              "zero_losses": True, "rows": rows, "sessions": sessions}
    (directory / "results.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--extended", action="store_true", help="Check DTLS 1.3 and IPv4/IPv6 fragments")
    args = parser.parse_args()
    verify(args.directory, args.extended)
