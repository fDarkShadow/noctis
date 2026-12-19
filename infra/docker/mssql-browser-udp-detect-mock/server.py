#!/usr/bin/env python3
"""SQL Server Browser (SSRP, UDP 1434) mock, no CVE.

MSSQLB_MODE
  vuln     answers 0x02 with a well-formed SVR_RESP (0x05, LE length, ServerName;...)
  badlen   same reply with a wrong length field
  nolist   well-formed header but no ServerName list
  other    echoes every datagram back
  patched  answers nothing
"""
import os
import socket
import struct

MODE = os.environ.get("MSSQLB_MODE", "patched")
PORT = int(os.environ.get("MSSQLB_PORT", "1434"))
BODY = b"ServerName;SQLHOST;InstanceName;MSSQLSERVER;IsClustered;No;Version;15.0.2000.5;tcp;1433;;"


def reply(body, delta=0):
    return b"\x05" + struct.pack("<H", len(body) + delta) + body


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "other":
            s.sendto(data, addr)
        elif data != b"\x02":
            continue
        elif MODE == "vuln":
            s.sendto(reply(BODY), addr)
        elif MODE == "badlen":
            s.sendto(reply(BODY, 7), addr)
        elif MODE == "nolist":
            s.sendto(reply(b"nothing here"), addr)


if __name__ == "__main__":
    main()
