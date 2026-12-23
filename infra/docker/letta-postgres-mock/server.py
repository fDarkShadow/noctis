#!/usr/bin/env python3
"""PostgreSQL v3 login mock for Letta's database (raw TCP), SCRAM-SHA-256 or MD5.

PG_MODE: vuln (letta/letta) | patched (strong password)
PG_VARIANT: "" (SCRAM) | md5 | any (accepts every proof) | trust (no password asked)
            | drop_first (closes the first connection, then accepts every proof)
"""
import base64
import hashlib
import hmac
import os
import socketserver
import struct

MODE = os.environ.get("PG_MODE", "patched")
VARIANT = os.environ.get("PG_VARIANT", "")
PORT = int(os.environ.get("PG_PORT", "5432"))
PASSWORD = "letta" if MODE == "vuln" else "Zr7!kQ2#vLm9xW4pTb8e"
OK = b"R" + struct.pack(">II", 8, 0)


def recv_n(s, n):
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise OSError("closed")
        buf += c
    return buf


def message(s):
    if recv_n(s, 1) != b"p":
        raise OSError("unexpected")
    return recv_n(s, struct.unpack(">I", recv_n(s, 4))[0] - 4)


def auth(code, data):
    return b"R" + struct.pack(">II", 8 + len(data), code) + data


def mac(key, msg):
    return hmac.new(key, msg, hashlib.sha256).digest()


def fail():
    body = b"SFATAL\x00C28P01\x00Mpassword authentication failed for user \"letta\"\x00\x00"
    return b"E" + struct.pack(">I", len(body) + 4) + body


def md5_login(s):
    salt = os.urandom(4)
    s.sendall(auth(5, salt))
    inner = hashlib.md5((PASSWORD + "letta").encode()).hexdigest()
    good = b"md5" + hashlib.md5(inner.encode() + salt).hexdigest().encode()
    s.sendall(OK if message(s).rstrip(b"\x00") == good else fail())


def scram_login(s):
    s.sendall(auth(10, b"SCRAM-SHA-256\x00\x00"))
    first = message(s).split(b"\x00", 1)[1][4:]
    bare = first.split(b",", 2)[2]
    nonce = bare.split(b"r=", 1)[1] + base64.b64encode(os.urandom(12))
    salt = os.urandom(16)
    server = b"r=" + nonce + b",s=" + base64.b64encode(salt) + b",i=4096"
    s.sendall(auth(11, server))
    head, proof = message(s).rsplit(b",p=", 1)
    salted = hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), salt, 4096)
    client_key = mac(salted, b"Client Key")
    text = bare + b"," + server + b"," + head
    signature = mac(hashlib.sha256(client_key).digest(), text)
    expected = bytes(a ^ b for a, b in zip(client_key, signature))
    if VARIANT in ("any", "drop_first") or base64.b64decode(proof) == expected:
        final = b"v=" + base64.b64encode(mac(mac(salted, b"Server Key"), text))
        s.sendall(auth(12, final) + OK)
    else:
        s.sendall(fail())


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        s.settimeout(8)
        try:
            recv_n(s, struct.unpack(">I", recv_n(s, 4))[0] - 4)
            self.server.connections += 1
            if VARIANT == "drop_first" and self.server.connections == 1:
                return
            if VARIANT == "trust":
                s.sendall(OK)
            elif VARIANT == "md5":
                md5_login(s)
            else:
                scram_login(s)
        except (OSError, IndexError, ValueError):
            return


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    connections = 0


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
