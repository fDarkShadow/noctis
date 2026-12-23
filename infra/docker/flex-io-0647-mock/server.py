#!/usr/bin/env python3
"""Rockwell 1794-AENTR EtherNet/IP (TCP 44818) identity mock (CVE-2026-0647).

FLEX_MODE:
  vuln     / 1794-AENTR/A at revision 2.12
  vuln_xt  / 1794-AENTRXT at revision 2.12
  patched  / 1794-AENTR/A at revision 2.13
  other    / another Rockwell device at revision 2.12
  banner   / answers with an unrelated text greeting
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("FLEX_MODE", "patched")
PORT = int(os.environ.get("FLEX_PORT", "44818"))
NAMES = {"vuln_xt": b"1794-AENTRXT/A FLEX I/O", "other": b"1756-L61/B LOGIX5561"}


def identity_reply(ctx):
    name = NAMES.get(MODE, b"1794-AENTR/A FLEX I/O")
    minor = 13 if MODE == "patched" else 12
    sockaddr = struct.pack(">hHBBBB", 2, 44818, 127, 0, 0, 1) + b"\x00" * 8
    ident = (struct.pack("<H", 1) + sockaddr + struct.pack("<HHHBBHIB", 1, 12, 7, 2, minor, 0x0030, 0x00C0FFEE, len(name))
             + name + b"\x03")
    data = struct.pack("<H", 1) + struct.pack("<HH", 0x000C, len(ident)) + ident
    return struct.pack("<HHIIQI", 0x0063, len(data), 0, 0, ctx, 0) + data


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(256)
        if MODE != "banner" and len(data) >= 24 and data[:2] == b"\x63\x00":
            c.sendall(identity_reply(struct.unpack("<Q", data[12:20])[0]))
        elif MODE == "banner":
            c.sendall(b"220 hello\r\n")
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
