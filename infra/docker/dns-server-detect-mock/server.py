#!/usr/bin/env python3
"""DNS server mock answering on UDP and TCP port 53.

Consumers: general/dns-server-detect-udp, general/dns-server-detect-tcp.

DNSD_MODE=vuln      answers any query like a DNS server: the query with the
                    QR (response) bit set in the flags.
DNSD_MODE=patched   no DNS service: UDP queries are dropped, TCP connections
                    are closed without a reply.
DNSD_MODE=echo      sends the query back unchanged (QR bit clear): an echo service.
DNSD_PORT           listening port (default 53).
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("DNSD_MODE", "patched")
PORT = int(os.environ.get("DNSD_PORT", "53"))


def answer(q):
    if MODE == "vuln" and len(q) >= 4:
        return q[:2] + bytes([q[2] | 0x80]) + q[3:]
    if MODE == "echo":
        return q
    return None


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
