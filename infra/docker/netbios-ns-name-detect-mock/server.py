#!/usr/bin/env python3
"""NetBIOS name service (UDP 137) node status mock (no CVE).

NBNS_MODE:
  vuln      answers the NBSTAT query with WORKSTATION<00>, WORKGROUP<00> (group) and FILESERVER<20>
  smbonly   answers only the *SMBSERVER query (the wildcard query gets no reply), like a host that ignores "*"
  patched   never answers
  echo      sends the received datagram back unchanged (must not be reported)
  wrongid   valid node status reply with another transaction ID (must not be reported)
  nonames   valid node status reply that lists no name (must not be reported)
"""
import os
import socket
import struct

MODE = os.environ.get("NBNS_MODE", "patched")
PORT = int(os.environ.get("NBNS_PORT", "137"))

NAMES = [(b"WORKSTATION", 0x00, 0x0400), (b"WORKGROUP", 0x00, 0x8400), (b"WORKSTATION", 0x20, 0x0400)]


def reply(req, names):
    txid = req[:2] if MODE != "wrongid" else bytes([req[0] ^ 0xFF, req[1]])
    body = bytes([len(names)])
    for name, suffix, flags in names:
        body += name.ljust(15) + bytes([suffix]) + struct.pack(">H", flags)
    body += b"\x00" * 6  # statistics (unit id)
    qname = req[12:46]
    rr = qname + struct.pack(">HHIH", 0x21, 1, 0, len(body)) + body
    return txid + struct.pack(">HHHHH", 0x8400, 0, 1, 0, 0) + rr


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(2048)
        if len(data) < 50 or MODE == "patched":
            continue
        smb = data[13:15] == b"CK" and data[15:17] == b"FD"
        if MODE == "echo":
            s.sendto(data, addr)
        elif MODE == "smbonly":
            if smb:
                s.sendto(reply(data, NAMES), addr)
        elif MODE == "nonames":
            s.sendto(reply(data, []), addr)
        else:
            s.sendto(reply(data, NAMES), addr)


if __name__ == "__main__":
    main()
