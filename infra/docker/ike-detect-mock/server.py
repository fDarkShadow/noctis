#!/usr/bin/env python3
"""IKE / ISAKMP (UDP) detection mock.

IKE_MODE:
  vuln     / answers an IKEv1 Main Mode request with an SA reply (echoes the initiator cookie, responder cookie set)
  notify   / rejects every proposal with a NO-PROPOSAL-CHOSEN notification (still an IKE service)
  v2       / answers with an IKEv2 INVALID_MAJOR_VERSION notification (version 2.0)
  natt     / like vuln, but only for datagrams carrying the 4-byte non-ESP marker (UDP 4500)
  badcookie/ answers with a well-formed reply carrying another initiator cookie
  patched  / answers nothing
  other    / echoes every datagram back (a reflecting UDP service)
"""
import os
import socket
import struct

MODE = os.environ.get("IKE_MODE", "patched")
PORT = int(os.environ.get("IKE_PORT", "500"))
RSPI = bytes.fromhex("a1b2c3d4e5f60718")


def header(ispi, nxt, ver, ex, body):
    return ispi + RSPI + bytes([nxt, ver, ex, 0]) + b"\x00" * 4 + struct.pack(">I", 28 + len(body)) + body


def sa_reply(ispi):
    # SA payload with one proposal / one transform (3DES, SHA-1, PSK, group 2)
    attrs = b"".join(struct.pack(">HH", a, v) for a, v in ((0x8001, 5), (0x8002, 2), (0x8003, 1), (0x8004, 2)))
    tr = b"\x00\x00" + struct.pack(">H", 8 + len(attrs)) + b"\x01\x01\x00\x00" + attrs
    pr = b"\x00\x00" + struct.pack(">H", 8 + len(tr)) + b"\x01\x01\x00\x01" + tr
    sa = b"\x00\x00" + struct.pack(">H", 12 + len(pr)) + b"\x00\x00\x00\x01\x00\x00\x00\x01" + pr
    return header(ispi, 1, 0x10, 2, sa)


def notify(ispi, ver, ex, code):
    n = b"\x00\x00" + struct.pack(">H", 12) + b"\x00\x00\x00\x01" + b"\x01\x00" + struct.pack(">H", code)
    return header(ispi, 11, ver, ex, n)


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        marker = data[:4] == b"\x00\x00\x00\x00"
        if MODE == "other":
            s.sendto(data, addr)
            continue
        pkt = data[4:] if marker else data
        if len(pkt) < 28 or pkt[17] != 0x10 or pkt[18] != 2:
            continue
        ispi = pkt[:8]
        if MODE == "vuln" and not marker:
            s.sendto(sa_reply(ispi), addr)
        elif MODE == "natt" and marker:
            s.sendto(b"\x00\x00\x00\x00" + sa_reply(ispi), addr)
        elif MODE == "notify" and not marker:
            s.sendto(notify(ispi, 0x10, 5, 14), addr)
        elif MODE == "v2" and not marker:
            s.sendto(notify(ispi, 0x20, 0x22, 5), addr)
        elif MODE == "badcookie" and not marker:
            s.sendto(sa_reply(b"\x00" * 8), addr)


if __name__ == "__main__":
    main()
