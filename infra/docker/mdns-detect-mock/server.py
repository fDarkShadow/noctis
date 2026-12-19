#!/usr/bin/env python3
"""mDNS responder mock on UDP 5353 (legacy unicast queries).

MDNS_MODE:
  vuln     - answers a query with a DNS response (QR set, id echoed, one PTR answer)
  patched  - no responder: queries are dropped
  echo     - sends the query back unchanged (QR clear): must not be reported
  empty    - DNS response with no answer record: must not be reported
"""
import os
import socket
import struct

MODE = os.environ.get("MDNS_MODE", "patched")
PORT = int(os.environ.get("MDNS_PORT", "5353"))


def answer(q):
    if len(q) < 12:
        return None
    if MODE == "echo":
        return q
    if MODE in ("vuln", "empty"):
        an = 1 if MODE == "vuln" else 0
        qsec = q[12:]
        r = q[:2] + struct.pack(">HHHHH", 0x8400, 1, an, 0, 0) + qsec
        if an:
            rdata = b"\x0c_workstation\x04_tcp\x05local\x00"
            r += b"\xc0\x0c" + struct.pack(">HHIH", 12, 1, 120, len(rdata)) + rdata
        return r
    return None


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        q, a = s.recvfrom(4096)
        r = answer(q)
        if r:
            s.sendto(r, a)


if __name__ == "__main__":
    main()
