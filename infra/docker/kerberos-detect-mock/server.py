#!/usr/bin/env python3
"""Kerberos KDC (UDP) detection mock.

KRB_MODE:
  vuln     / answers an AS-REQ with a KRB-ERROR (KDC_ERR_C_PRINCIPAL_UNKNOWN)
  asrep    / answers with a short-form AS-REP skeleton (APPLICATION 11)
  badlen   / KRB-ERROR whose DER length does not cover the datagram
  patched  / answers nothing
  other    / echoes every datagram back (an AS-REQ is APPLICATION 10, never accepted)
"""
import os
import socket

MODE = os.environ.get("KRB_MODE", "patched")
PORT = int(os.environ.get("KRB_PORT", "88"))


def der(tag, body):
    n = len(body)
    ln = bytes([n]) if n < 128 else b"\x81" + bytes([n])
    return bytes([tag]) + ln + body


def krb_error(code=6):
    body = (
        der(0xA0, b"\x02\x01\x05") + der(0xA1, b"\x02\x01\x1e")
        + der(0xA4, der(0x18, b"20261218101500Z")) + der(0xA5, b"\x02\x01\x00")
        + der(0xA6, bytes([2, 1, code])) + der(0xA9, der(0x1B, b"NOCTIS"))
        + der(0xAA, der(0x30, der(0xA0, b"\x02\x01\x02") + der(0xA1, der(0x30, der(0x1B, b"krbtgt") + der(0x1B, b"NOCTIS")))))
    )
    return der(0x7E, der(0x30, body))


def as_rep():
    body = der(0xA0, b"\x02\x01\x05") + der(0xA1, b"\x02\x01\x0b") + der(0xA3, der(0x1B, b"NOCTIS"))
    return der(0x6B, der(0x30, body))


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "other":
            s.sendto(data, addr)
        elif data[:1] != b"\x6a":
            continue
        elif MODE == "vuln":
            s.sendto(krb_error(), addr)
        elif MODE == "asrep":
            s.sendto(as_rep(), addr)
        elif MODE == "badlen":
            s.sendto(krb_error() + b"\x00\x00", addr)


if __name__ == "__main__":
    main()
