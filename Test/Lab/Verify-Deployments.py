"""Check collector journals produced by live deployment exercises."""
import argparse
import json
import sqlite3
from pathlib import Path


def windows(rows):
    assert any(f.get("krb_tgs_reply") for _, _, f in rows), "Kerberos service ticket"
    assert any(f.get("smb_selected_dialect") == "0x0311" for _, _, f in rows), "SMB 3.1.1"
    assert any(f.get("smb_signed_message_observed") for _, _, f in rows), "SMB signing"
    assert any(f.get("smb_encrypted_transform_observed") for _, _, f in rows), "SMB encryption"
    assert any(f.get("smb_named_pipe_rpc_observed") and f.get("rpc_binds") for _, _, f in rows), "RPC over SMB"
    levels = {b["protection_level"] for _, n, f in rows if n == "DCE/RPC" for b in f.get("rpc_binds", [])}
    assert {"Packet integrity", "Packet privacy"} <= levels, levels
    assert any(f.get("ldap_session_protection") == "Sealed" for _, _, f in rows), "LDAP SASL sealing"
    assert any(n.startswith("TLS ") and f.get("ldap_starttls_result") == "success" for _, n, f in rows), "LDAP TLS"
    assert any(p == 636 and n.startswith("TLS ") for p, n, _ in rows), "LDAPS"
    assert any(n.startswith("TLS ") and f.get("rdp_selected_protocol") in (2, 8) for _, n, f in rows), "RDP NLA"
    assert any(f.get("winrm_encrypted_envelope") in ("Kerberos", "SPNEGO") for _, _, f in rows), "WinRM"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    suites = {suite.__name__: suite for suite in (windows,)}
    parser.add_argument("suite", choices=suites)
    parser.add_argument("journals", nargs="+", type=Path)
    args = parser.parse_args()
    rows = []
    for path in args.journals:
        with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True) as db:
            losses = list(db.execute("SELECT capture_lost,queue_lost,storage_lost FROM capture_sessions"))
            assert losses and not any(any(session) for session in losses), losses
            for port, name, raw in db.execute("SELECT destination_port,tls_name,crypto_json FROM connections"):
                assert "private-marker" not in raw, "Private test marker in connection evidence"
                rows.append((port, name, json.loads(raw)))
    suites[args.suite](rows)
    print(f"Verified {args.suite} deployment evidence across {len(rows)} rows.")


if __name__ == "__main__":
    main()
