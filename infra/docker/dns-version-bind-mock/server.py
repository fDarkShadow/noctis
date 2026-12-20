#!/usr/bin/env python3
"""DNS version.bind mock for remote-banner (version-by-banner) feeds.

UDP only. Answers the CHAOS-class TXT query for version.bind with $BIND_VERSION as the TXT string
(like a BIND resolver that exposes its version); every other query gets REFUSED. BIND_VERSION unset or
empty = a server that hides its version: the query is answered with REFUSED as well.

BIND_VERSION  version string returned, e.g. "9.16.1-Ubuntu" or "9.11.4-P2-RedHat-9.11.4-26.P2.el7"
BIND_PORT     listening port (default 53)
"""
import os
import socket

PORT = int(os.environ.get("BIND_PORT", "53"))
VERSION = os.environ.get("BIND_VERSION", "")
QNAME = b"\x07version\x04bind\x00"


def reply(q):
    if len(q) < 12:
        return None
    qend = q.find(b"\x00", 12) + 1
    qname = q[12:qend]
    qtype, qclass = q[qend:qend + 2], q[qend + 2:qend + 4]
    question = q[12:qend + 4]
    if qname.lower() == QNAME and qtype == b"\x00\x10" and qclass == b"\x00\x03" and VERSION:
        txt = VERSION.encode()
        ans = b"\xc0\x0c\x00\x10\x00\x03\x00\x00\x00\x00" + (len(txt) + 1).to_bytes(2, "big") + bytes([len(txt)]) + txt
        return q[:2] + b"\x84\x00" + b"\x00\x01\x00\x01\x00\x00\x00\x00" + question + ans
    return q[:2] + b"\x84\x05" + b"\x00\x01\x00\x00\x00\x00\x00\x00" + question


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        q, a = s.recvfrom(4096)
        r = reply(q)
        if r:
            s.sendto(r, a)


if __name__ == "__main__":
    main()
