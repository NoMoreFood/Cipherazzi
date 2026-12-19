"""Exercise adapter replacement with a dedicated WireGuard tunnel and two trusted TLS listeners."""

import argparse
import ipaddress
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import subprocess
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("collector", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--tunnel", required=True, help="Running lab WireGuard tunnel to restart")
    parser.add_argument("--inside", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--outside", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--port", type=int, default=443)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,32}", args.tunnel) or args.inside == args.outside:
        parser.error("Supply a lab tunnel name and distinct listener addresses")
    args.output.mkdir(parents=True)
    database = args.output / "capture.db"
    log = args.output / "capture.log"

    def adapters():
        listing = subprocess.check_output([args.collector, "--list-sources"])
        return set(re.findall(rb"^(\d+)\twireguard\.sys\t", listing, re.I | re.M))

    initial = adapters()
    if not initial:
        raise RuntimeError("Packet Monitor did not enumerate a WireGuard adapter")
    with log.open("wb") as output, subprocess.Popen(
            [args.collector, "--db", database, "--no-loopback", "--duration", "30"],
            stdout=output, stderr=subprocess.STDOUT) as capture:
        try:
            for _ in range(100):
                if b"Capturing TLS" in log.read_bytes():
                    break
                if capture.poll() is not None:
                    raise RuntimeError(log.read_text(errors="replace"))
                time.sleep(0.1)
            else:
                raise TimeoutError("Collector did not start")

            # Restart only the named lab tunnel. Its replacement must receive a new Packet Monitor ID.
            subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                            "$ErrorActionPreference='Stop'; $s=Get-Service -Name $env:CIPHERAZZI_TEST_SERVICE; "
                            "if ($s.Status -ne 'Running') { throw 'Start the lab tunnel first' }; "
                            "Restart-Service -InputObject $s"],
                           env={**os.environ, "CIPHERAZZI_TEST_SERVICE": "WireGuardTunnel$" + args.tunnel},
                           check=True, timeout=15)
            time.sleep(11)
            if capture.poll() is not None or not adapters() - initial:
                raise RuntimeError("Adapter refresh failed: " + log.read_text(errors="replace"))

            # Only the new adapter can observe the inner TLS handshake.
            context = ssl.create_default_context()
            for address in (args.inside, args.outside):
                with socket.create_connection((str(address), args.port), timeout=4) as client:
                    with context.wrap_socket(client, server_hostname=str(address)):
                        pass
            if capture.wait(timeout=35):
                raise RuntimeError(log.read_text(errors="replace"))
        finally:
            if capture.poll() is None:
                capture.terminate()

    with sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True) as journal:
        peers = {row[0] for row in journal.execute(
            "SELECT destination_address FROM connections WHERE destination_port=? AND state='hellos_observed'",
            (args.port,))}
        assert {str(args.inside), str(args.outside)} <= peers, peers
        assert journal.execute("SELECT capture_lost,queue_lost,storage_lost FROM capture_sessions").fetchall() == [
            (0, 0, 0)]
    print("TLS observed inside and outside the replacement WireGuard tunnel.")


if __name__ == "__main__":
    main()
