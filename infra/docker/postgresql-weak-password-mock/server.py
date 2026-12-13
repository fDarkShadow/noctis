#!/usr/bin/env python3
"""PostgreSQL v3 wire-protocol MD5 login mock (raw TCP).

PG_MODE:
  vuln     the postgres user has the weak password "postgres"
  patched  the postgres user has a strong password (weak ones are rejected)
  honeypot every password is accepted
  trust    no password asked: AuthenticationOk right after the startup message
"""
import hashlib
import os
import socketserver
import struct

MODE = os.environ.get("PG_MODE", "patched")
PORT = int(os.environ.get("PG_PORT", "5432"))
SALT = bytes.fromhex("a1b2c3d4")
USER = "postgres"
PASSWORD = "postgres" if MODE == "vuln" else "Zr7!kQ2#vLm9xW4pTb8e"


def recv_n(s, n):
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise OSError("closed")
        buf += c
    return buf


def expected():
    inner = hashlib.md5((PASSWORD + USER).encode()).hexdigest()
    return b"md5" + hashlib.md5(inner.encode() + SALT).hexdigest().encode()


def error(msg):
    body = b"SFATAL\x00C28P01\x00M" + msg + b"\x00\x00"
    return b"E" + struct.pack(">I", len(body) + 4) + body


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        s.settimeout(6)
        try:
            n = struct.unpack(">I", recv_n(s, 4))[0]
            recv_n(s, n - 4)
            if MODE == "trust":
                s.sendall(b"R" + struct.pack(">II", 8, 0))
                return
            s.sendall(b"R" + struct.pack(">II", 12, 5) + SALT)
            if recv_n(s, 1) != b"p":
                return
            n = struct.unpack(">I", recv_n(s, 4))[0]
            pw = recv_n(s, n - 4).rstrip(b"\x00")
            if MODE == "honeypot" or pw == expected():
                s.sendall(b"R" + struct.pack(">II", 8, 0))
            else:
                s.sendall(error(b"password authentication failed for user postgres"))
        except OSError:
            return


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
