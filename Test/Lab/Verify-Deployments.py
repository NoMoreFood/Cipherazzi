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
    assert {"Signed", "Sealed"} <= {f.get("ldap_session_protection") for _, _, f in rows}, "LDAP SASL"
    assert any(n.startswith("TLS ") and f.get("ldap_starttls_result") == "success" for _, n, f in rows), "LDAP TLS"
    assert any(p == 636 and n.startswith("TLS ") for p, n, _ in rows), "LDAPS"
    assert any(n.startswith("TLS ") and f.get("rdp_selected_protocol") in (2, 8) for _, n, f in rows), "RDP NLA"
    assert any(f.get("winrm_encrypted_envelope") in ("Kerberos", "SPNEGO") and
               f.get("encryption") == "WinRM message encryption indicated" for _, _, f in rows), "WinRM"


def messaging(rows):
    plugins = {"caching_sha2_password", "mysql_native_password"}
    assert plugins <= {f.get("mysql_server_authentication_plugin") for _, _, f in rows
                       if f.get("mysql_server_authentication_result") == "Accepted"}, "SQL logins"
    assert plugins <= {f.get("mysql_server_authentication_plugin") for _, n, f in rows
                       if n.startswith("TLS ") and f.get("mysql_tls_requested")}, "SQL TLS upgrades"
    assert any(f.get("mongodb_command") in ("hello", "isMaster", "ismaster") for _, _, f in rows), "MongoDB"
    assert {"HELLO", "AUTH"} <= {f.get("redis_command") for _, _, f in rows if f.get("redis_auth_observed")}
    assert {"3.1.1", "5.0"} <= {f.get("mqtt_version") for _, _, f in rows if f.get("mqtt_password_field_observed")}
    assert {"0-9-1", "1.0"} <= {f.get("amqp_version") for _, _, f in rows}
    assert {27017, 6380, 8883, 5671} <= {p for p, n, _ in rows if n.startswith("TLS ")}, "Direct TLS"
    assert any("kafka_api_versions_request" in f and f.get("kafka_sasl_requested") == "PLAIN"
               for _, n, f in rows if n == "Kafka"), "Kafka SASL"


def authentication(rows):
    for protocol in ("EAPOL", "RADIUS"):
        events = [f for _, n, f in rows if n == protocol]
        methods = {"EAP-TLS", "PEAP", "EAP-TTLS"}
        assert methods <= {f.get("eap_method") for f in events if f.get("eap_tls_client_hello")}, protocol
        assert methods <= {f.get("eap_method") for f in events if f.get("eap_tls_selected_cipher")}, protocol
        assert any(f.get("eap_tls_more_fragments") and f.get("eap_tls_selected_version") for f in events)
        assert sum(f.get("eap_code") == 3 for f in events) >= len(methods), protocol
    assert sum(f.get("radius_operation") == "Access-Accept" for _, _, f in rows) >= 3
    assert {"1", "2c", "3"} <= {f.get("snmp_version") for _, n, f in rows if n == "SNMP"}
    levels = {(f.get("snmp_security_level"), f.get("encryption")) for _, n, f in rows
              if n == "SNMP" and f.get("snmp_version") == "3"}
    assert levels == {("noAuthNoPriv", "Unencrypted"), ("authNoPriv", "Unencrypted"),
                      ("authPriv", "SNMP privacy indicated")}, levels


def internet(rows):
    upgrades = {f.get("starttls_protocol") for _, n, f in rows
                if n.startswith("TLS ") and f.get("starttls_result") == "Accepted"}
    assert {"SMTP", "IMAP", "POP3", "FTP", "XMPP"} <= upgrades, upgrades
    assert {465, 993, 995, 443} <= {p for p, n, _ in rows if n.startswith("TLS ")}, "Direct TLS"
    assert {"UDP", "TCP"} <= {f.get("transport") for _, n, f in rows if n == "DNS"}
    assert {"DoT offered", "DoQ offered"} <= {f.get("dns_transport") for _, _, f in rows}
    assert any(f.get("stun_ice_role") and f.get("stun_integrity_sha1_present") for _, _, f in rows), "ICE"
    assert any(f.get("turn_method") == "Allocate" and f.get("stun_message_class") == "Success response"
               for _, _, f in rows), "TURN allocation"
    assert any(n.startswith("DTLS ") and 1 in f.get("srtp_offered_profiles", []) for _, n, f in rows), "DTLS-SRTP"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    suites = {suite.__name__: suite for suite in (windows, messaging, authentication, internet)}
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
                rows.append((port, name or "", json.loads(raw)))
    suites[args.suite](rows)
    print(f"Verified {args.suite} deployment evidence across {len(rows)} rows.")


if __name__ == "__main__":
    main()
