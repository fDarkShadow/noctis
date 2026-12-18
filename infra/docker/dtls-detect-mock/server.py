#!/usr/bin/env python3
"""DTLS (UDP) detection mock.

DTLS_MODE:
  vuln     / answers a DTLS ClientHello with a HelloVerifyRequest (cookie exchange)
  alert    / answers a DTLS ClientHello with a fatal handshake_failure alert
  patched  / answers nothing
  other    / echoes every datagram back (a reflecting UDP service)
"""
import os
import socket
import struct

MODE = os.environ.get("DTLS_MODE", "patched")
PORT = int(os.environ.get("DTLS_PORT", "5684"))


def hello_verify(ver):
    body = b"\xfe\xff" + b"\x10" + bytes(range(16))
    hs = b"\x03" + len(body).to_bytes(3, "big") + b"\x00\x00" + b"\x00\x00\x00" + len(body).to_bytes(3, "big") + body
    return b"\x16" + ver + b"\x00\x00" + b"\x00" * 6 + struct.pack(">H", len(hs)) + hs


def alert(ver):
    return b"\x15" + ver + b"\x00\x00" + b"\x00" * 6 + b"\x00\x02" + b"\x02\x28"


def is_client_hello(d):
    return len(d) > 30 and d[0] == 0x16 and d[1:3] == b"\xfe\xff" and d[13] == 0x01


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "vuln" and is_client_hello(data):
            s.sendto(hello_verify(b"\xfe\xff"), addr)
        elif MODE == "alert" and is_client_hello(data):
            s.sendto(alert(b"\xfe\xfd"), addr)
        elif MODE == "other":
            s.sendto(data, addr)


if __name__ == "__main__":
    main()
