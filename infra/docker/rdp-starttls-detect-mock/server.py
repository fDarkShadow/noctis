#!/usr/bin/env python3
"""RDP negotiation mock (TCP 3389, no CVE). Listens on RDP_PORT (default 3389).

RDP_MODE:
  vuln     answers the X.224 Connection Request with a Negotiation Response selecting TLS (1)
  vuln_nla same, selecting CredSSP (2)
  rdpsec   Negotiation Response selecting standard RDP security (0): not TLS, must not be reported
  failure  RDP Negotiation Failure (type 3): must not be reported
  patched  accepts the connection and closes it without a reply
  other    answers with an unrelated text greeting
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("RDP_MODE", "patched")
PORT = int(os.environ.get("RDP_PORT", "3389"))


def response(typ, proto):
    return bytes([3, 0, 0, 19, 14, 0xD0, 0, 0, 0x12, 0x34, 0, typ, 0]) + struct.pack("<HI", 8, proto)


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(512)
        ok = len(data) >= 19 and data[0] == 3 and data[5] == 0xE0
        if not ok:
            return
        if MODE == "vuln":
            c.sendall(response(2, 1))
        elif MODE == "vuln_nla":
            c.sendall(response(2, 2))
        elif MODE == "rdpsec":
            c.sendall(response(2, 0))
        elif MODE == "failure":
            c.sendall(response(3, 5))
        elif MODE == "other":
            c.sendall(b"220 hello world\r\n")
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
