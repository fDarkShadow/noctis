#!/usr/bin/env python3
"""Pi-hole DNS detection mock (no CVE), UDP + TCP.

PIHOLE_DET_MODE
  vuln     answers the CH TXT query version.FTL with "v5.2.1"; any other name gets NXDOMAIN-style empty reply
  patched  no DNS service (UDP dropped, TCP closed)
  echo     answers every name with the version string (control must suppress it)
  partial  answers version.FTL with no answer (NOERROR, ancount 0)
PIHOLE_PORT  listening port (default 53)
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("PIHOLE_DET_MODE", "patched")
PORT = int(os.environ.get("PIHOLE_PORT", "53"))
TXT = b"v5.2.1"


def answer(q):
    if MODE == "patched" or len(q) < 13:
        return None
    # question section: labels until the zero byte, then qtype/qclass
    i = 12
    labels = []
    while i < len(q) and q[i] != 0:
        n = q[i]
        labels.append(q[i + 1:i + 1 + n])
        i += 1 + n
    qend = i + 1 + 4
    question = q[12:qend]
    is_ftl = labels == [b"version", b"FTL"]
    flags = b"\x81\x80"
    if MODE == "partial":
        return q[:2] + flags + b"\x00\x01\x00\x00\x00\x00\x00\x00" + question
    if MODE == "echo" or (MODE == "vuln" and is_ftl):
        rr = b"\xc0\x0c\x00\x10\x00\x03\x00\x00\x00\x00" + struct.pack(">H", len(TXT) + 1) + bytes([len(TXT)]) + TXT
        return q[:2] + flags + b"\x00\x01\x00\x01\x00\x00\x00\x00" + question + rr
    return q[:2] + b"\x81\x83" + b"\x00\x01\x00\x00\x00\x00\x00\x00" + question


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        q, a = s.recvfrom(4096)
        r = answer(q)
        if r:
            s.sendto(r, a)


def tcp_client(c):
    try:
        c.settimeout(10)
        head = c.recv(2)
        if len(head) < 2:
            return
        n = struct.unpack(">H", head)[0]
        q = b""
        while len(q) < n:
            chunk = c.recv(n - len(q))
            if not chunk:
                return
            q += chunk
        r = answer(q)
        if r:
            c.sendall(struct.pack(">H", len(r)) + r)
    except OSError:
        pass
    finally:
        c.close()


def main():
    threading.Thread(target=udp, daemon=True).start()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=tcp_client, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
