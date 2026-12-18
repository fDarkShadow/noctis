#!/usr/bin/env python3
"""DHCP server (UDP) detection mock.

DHCP_MODE:
  vuln     / answers a DHCPINFORM with a DHCPACK (same xid, magic cookie, option 53 = 5)
  nak      / answers with a DHCPNAK (message type 6): a DHCP server, but not the answer the check accepts
  badxid   / answers with a DHCPACK carrying another transaction ID
  patched  / answers nothing
  other    / echoes every datagram back (a reflecting UDP service)
"""
import os
import socket

MODE = os.environ.get("DHCP_MODE", "patched")
PORT = int(os.environ.get("DHCP_PORT", "67"))
COOKIE = b"\x63\x82\x53\x63"


def reply(req, mtype, xid=None):
    hdr = b"\x02\x01\x06\x00" + (xid or req[4:8]) + b"\x00" * 4 + b"\x00" * 16 + req[28:44]
    hdr += b"\x00" * 192
    opts = b"\x35\x01" + bytes([mtype]) + b"\x36\x04\x0a\x00\x00\x01" + b"\x01\x04\xff\xff\xff\x00" + b"\xff"
    return hdr + COOKIE + opts


def is_inform(d):
    if len(d) < 241 or d[0] != 1 or d[236:240] != COOKIE:
        return False
    i = 240
    while i + 2 < len(d) and d[i] != 0xFF:
        if d[i] == 0:
            i += 1
            continue
        if d[i] == 53 and d[i + 2] == 8:
            return True
        i += 2 + d[i + 1]
    return False


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "other":
            s.sendto(data, addr)
        elif not is_inform(data):
            continue
        elif MODE == "vuln":
            s.sendto(reply(data, 5), addr)
        elif MODE == "nak":
            s.sendto(reply(data, 6), addr)
        elif MODE == "badxid":
            s.sendto(reply(data, 5, b"\xde\xad\xbe\xef"), addr)


if __name__ == "__main__":
    main()
