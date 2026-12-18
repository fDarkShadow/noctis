#!/usr/bin/env python3
"""IBM Db2 Administration Server discovery (UDP 523) mock.

DAS_MODE:
  vuln     / answers DB2GETADDR with a DB2RETADDR reply carrying SQL09074
  patched  / answers nothing
  other    / answers every datagram with "NO" (a different UDP service)
  nosql    / DB2RETADDR reply without the SQL release code at offset 11
  short    / only the 10-byte DB2RETADDR prefix
"""
import os
import socket

MODE = os.environ.get("DAS_MODE", "patched")
PORT = int(os.environ.get("DAS_PORT", "523"))
FULL = b"DB2RETADDR\x00SQL09074\x00" + b"\x00" * 20


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if not data.startswith(b"DB2GETADDR") and MODE != "other":
            continue
        if MODE == "vuln":
            s.sendto(FULL, addr)
        elif MODE == "nosql":
            s.sendto(b"DB2RETADDR\x00XXX09074\x00" + b"\x00" * 20, addr)
        elif MODE == "short":
            s.sendto(b"DB2RETADDR", addr)
        elif MODE == "other":
            s.sendto(b"NO", addr)


if __name__ == "__main__":
    main()
