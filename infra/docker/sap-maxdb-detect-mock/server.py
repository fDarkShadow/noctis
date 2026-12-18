#!/usr/bin/env python3
"""SAP MaxDB x_server (TCP 7210) detection mock (no CVE). Pure byte-string simulation.

MAXDB_MODE:
  vuln     answers the pdbmsrv session request, then the dbm_version request with a VERSION block
  slow     like vuln, the first reply is 6.5 s late (after the 5 s read timeout)
  noversion answers the session request but the dbm_version reply has no VERSION (must not be reported)
  patched  accepts the connection and answers nothing
  echo     sends the received bytes back (honeypot, must not be reported)
  other    answers with an unrelated text greeting
"""
import os
import socket
import threading
import time

MODE = os.environ.get("MAXDB_MODE", "patched")
PORT = int(os.environ.get("MAXDB_PORT", "7210"))

HDR1 = bytes.fromhex("3a000000035b0000010000000f0000000000040000000000") + b"\x00\x00\x00\x00\x00\x00\x00\x00"
SESSION = HDR1 + b"\x00\x04\x00\x00\x07I3432\x00\x04pdbmsrv\x00"
VERSION = (bytes.fromhex("5c000000033f000001000000c00b00000000040028000000")
           + b"OK\nVERSION            = 7.9.08\nBUILD              = 038-000-001-002\n"
             b"OS                 = LINUX\nINSTROOT           = /opt/sdb/programs\n")
NOVER = bytes.fromhex("1c000000033f000001000000c00b0000000004000c000000") + b"OK\nOS = LINUX\n"


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(2048)
        if not data:
            return
        if MODE == "echo":
            c.sendall(data)
            data = c.recv(2048)
            if data:
                c.sendall(data)
            return
        if MODE == "other":
            c.sendall(b"220 hello pdbmsrv\r\n")
            return
        if MODE == "patched":
            return
        if data[:2] != b"\x5a\x00":
            return
        if MODE == "slow":
            time.sleep(6.5)
        c.sendall(SESSION)
        data = c.recv(2048)
        if data and b"dbm_version" in data:
            c.sendall(NOVER if MODE == "noversion" else VERSION)
        time.sleep(0.5)
    except OSError:
        pass
    finally:
        c.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
