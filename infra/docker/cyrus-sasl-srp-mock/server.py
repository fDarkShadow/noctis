#!/usr/bin/env python3
"""SMTP / IMAP server offering the Cyrus SASL SRP mechanism (CVE-2026-129483).

SRP_MODE=vuln      : SMTP, SRP offered, A = N accepted for the account "alice"
SRP_MODE=vuln_imap : the same over IMAP
SRP_MODE=patched   : SMTP without SRP (upstream removed the plugin)
"""
import base64
import hashlib
import os
import socketserver
import struct

MODE = os.environ.get("SRP_MODE", "patched")
PORT = 143 if MODE == "vuln_imap" else 25
# 1024-bit group of RFC 5054, generator 2
N = int(
    "EEAF0AB9ADB38DD69C33F80AFA8FC5E86072618775FF3C0B9EA2314C9C256576D674DF7496EA81D3383B4813D692C6E0E0D5D8E2"
    "50B98BE48E495C1D6089DAD15DC7D7B46154D6B6CE8EF4AD69B15D4982559B297BCF1885C529F566660E57EC68EDBC3C05726CC0"
    "2FD4CBF4976EAA9AFD5138FE8376435B9FC61D2FC0EB06E3",
    16,
)
G = 2
OPTIONS = b"mda=SHA-1"


def sha(data):
    return hashlib.sha1(data).digest()


def mpi(n):
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return struct.pack(">H", len(raw)) + raw


def raw_int(n):
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def buf(body):
    return struct.pack(">I", len(body)) + body


class Reader:
    def __init__(self, data):
        if len(data) < 4 or struct.unpack(">I", data[:4])[0] != len(data) - 4:
            raise ValueError("bad SRP buffer")
        self.data, self.at = data, 4

    def take(self, size_len):
        n = int.from_bytes(self.data[self.at : self.at + size_len], "big")
        self.at += size_len
        out = self.data[self.at : self.at + n]
        if len(out) != n:
            raise ValueError("short SRP buffer")
        self.at += n
        return out


class Handler(socketserver.StreamRequestHandler):
    def send(self, line):
        self.wfile.write((line + "\r\n").encode())

    def line(self):
        return self.rfile.readline(8192).decode(errors="replace").rstrip("\r\n")

    def handle(self):
        imap = MODE == "vuln_imap"
        self.send("* OK [CAPABILITY IMAP4rev1] mail ready" if imap else "220 mail.test ESMTP Postfix")
        while True:
            line = self.line()
            if not line:
                return
            upper = line.upper()
            if upper.startswith("EHLO"):
                mechs = "PLAIN LOGIN" if MODE == "patched" else "SRP PLAIN"
                self.send("250-mail.test\r\n250-AUTH %s\r\n250 8BITMIME" % mechs)
            elif upper == "N0 CAPABILITY":
                self.send("* CAPABILITY IMAP4rev1 AUTH=SRP AUTH=PLAIN\r\nn0 OK done")
            elif upper in ("AUTH SRP", "N1 AUTHENTICATE SRP") and MODE != "patched":
                try:
                    ok = self.srp(imap)
                except (ValueError, IndexError):
                    ok = False
                if imap:
                    self.send("n1 OK authenticated" if ok else "n1 NO authentication failed")
                else:
                    self.send("235 2.7.0 Authentication successful" if ok else "535 5.7.8 authentication failed")
            elif upper == "QUIT":
                return
            else:
                self.send("502 5.5.2 not recognized")

    def challenge(self, imap, data):
        self.send(("+ " if imap else "334 ") + base64.b64encode(data).decode())
        return base64.b64decode(self.line())

    def srp(self, imap):
        first = Reader(self.challenge(imap, b""))
        user = first.take(2)
        first.take(2)
        if user != b"alice":
            return False
        salt = os.urandom(16)
        big_b = int.from_bytes(os.urandom(127), "big")
        reply = buf(
            b"\x00" + mpi(N) + mpi(G) + bytes([len(salt)]) + salt + mpi(big_b) + struct.pack(">H", len(OPTIONS)) + OPTIONS
        )
        second = Reader(self.challenge(imap, reply))
        big_a = int.from_bytes(second.take(2), "big")
        m1 = second.take(1)
        if big_a == 0 or big_a % N != 0:
            return False  # only the zero-secret case can be checked without a password
        ng = bytes(x ^ y for x, y in zip(sha(raw_int(N)), sha(raw_int(G))))
        expected = sha(ng + sha(user) + salt + raw_int(big_a) + raw_int(big_b) + sha(b"") + sha(user) + sha(OPTIONS))
        if m1 != expected:
            return False
        self.challenge(imap, buf(b"\x14" + os.urandom(20) + b"\x10" + os.urandom(16) + b"\x00\x00" + b"\x00" * 4))
        return True


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
