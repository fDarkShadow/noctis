#!/usr/bin/env python3
"""Kerberos KDC (TCP) detection mock.

KRB_MODE:
  vuln     / answers a length-prefixed AS-REQ with a KRB-ERROR (KDC_ERR_C_PRINCIPAL_UNKNOWN)
  asrep    / answers with a short-form AS-REP skeleton (APPLICATION 11)
  badlen   / KRB-ERROR whose TCP length prefix is wrong
  patched  / accepts the connection and sends nothing
  other    / echoes every byte back (an AS-REQ is APPLICATION 10, never accepted)
"""
import os
import socketserver
import struct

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


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(65535)
        if not data:
            return
        if MODE == "other":
            self.request.sendall(data)
            return
        if MODE == "patched" or len(data) < 5 or data[4:5] != b"\x6a":
            return
        if MODE == "vuln":
            m = krb_error()
            self.request.sendall(struct.pack(">I", len(m)) + m)
        elif MODE == "asrep":
            m = as_rep()
            self.request.sendall(struct.pack(">I", len(m)) + m)
        elif MODE == "badlen":
            m = krb_error()
            self.request.sendall(struct.pack(">I", len(m) + 7) + m)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
