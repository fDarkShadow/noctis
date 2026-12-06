#!/usr/bin/env python3
"""Erlang port mapper (epmd) + distribution-protocol mock for CVE-2022-24706.

The real vulnerability: a CouchDB node ships with a default, well-known Erlang
magic cookie ("monster") on an exposed distribution port, so any peer can
complete the distribution handshake and gain code execution. The feed first
asks epmd for the node's port, then speaks the handshake on one socket:

  epmd (4369):
    client → NAMES_REQ  [0x0001]['n']
    server → [epmd port:4] "name couchdb at port 9100\\n", then closes

  distribution (9100):
    client → name       [len]['n'][version=5][flags:4][node name]
    server → status     [0x0003]['s']"ok"     ("not_allowed" when mandatory
                                               capability flags are missing)
    server → challenge  'N' (version 6, the client set DFLAG_HANDSHAKE_23):
                          ['N'][flags:8][challenge:4][creation:4][nlen:2][name]
                        'n' (version 5, ERL_OTP=22):
                          ['n'][version:2][flags:4][challenge:4][name]
    client → complement [0x0009]['c'][high flags:4][creation:4]   ('N' only)
    client → reply      [0x0015]['r'][client challenge:4][digest:16]
    server → ack        [0x0011]['a'][MD5(cookie + decimal(client challenge))]
                        iff digest == MD5(cookie + decimal(our challenge))

This mirrors what a real OTP 25 node answers (verified against erts with
`-setcookie monster`, issue #2458): a name frame with flags 0 gets
"snot_allowed", and a version 6 node expects the complement before the reply.

Environment:
  ERL_COOKIE  the node's cookie ("monster" = vulnerable default).
  ERL_OTP     "25" (default) — enforce the OTP 25 mandatory flags and answer
              with an 'N' challenge when the client set DFLAG_HANDSHAKE_23;
              "22" — a pre-OTP 23 node: no flag check, always an 'n' challenge.
  ERL_SPLIT=1 send the status and the challenge as two writes 1 s apart (the
              feed must read the challenge that follows a lone "sok").
  ERL_ECHO=1  the distribution port is a plain TCP echo service (no greeting,
              mirrors every byte): it sends the client's own 'r' frame back,
              which is not an ack — the feed must stay clean (issue #2379).
"""
import hashlib
import os
import socket
import struct
import threading
import time

COOKIE = os.environ.get("ERL_COOKIE", "monster")
EPMD_PORT = int(os.environ.get("ERL_EPMD_PORT", "4369"))
DIST_PORT = int(os.environ.get("ERL_DIST_PORT", "9100"))
OTP = os.environ.get("ERL_OTP", "25")
SPLIT = os.environ.get("ERL_SPLIT", "") == "1"
ECHO = os.environ.get("ERL_ECHO", "") == "1"

NODE_NAME = b"couchdb@mock"
CHALLENGE = 0x8F15EC09

DFLAG_HANDSHAKE_23 = 0x01000000
# Capability flags an OTP 25 node refuses to do without (found bit by bit on a
# real node): EXTENDED_REFERENCES, FUN_TAGS, NEW_FUN_TAGS, EXTENDED_PIDS_PORTS,
# EXPORT_PTR_TAG, BIT_BINARIES, NEW_FLOATS, UTF8_ATOMS, MAP_TAG, BIG_CREATION,
# HANDSHAKE_23.
MANDATORY_OTP25 = 0x01070F94


def frame(body: bytes) -> bytes:
    return struct.pack(">H", len(body)) + body


class Reader:
    """Buffered reader of [len:2][body] frames."""

    def __init__(self, conn):
        self.conn = conn
        self.buf = b""

    def frame(self):
        while True:
            if len(self.buf) >= 2:
                n = struct.unpack(">H", self.buf[:2])[0]
                if len(self.buf) >= 2 + n:
                    body, self.buf = self.buf[2:2 + n], self.buf[2 + n:]
                    return body
            data = self.conn.recv(4096)
            if not data:
                return None
            self.buf += data


def challenge_frame(version6: bool) -> bytes:
    if version6:
        body = (
            b"N"
            + struct.pack(">Q", 0x0000000D07DF7FBD)  # flags
            + struct.pack(">I", CHALLENGE)
            + struct.pack(">I", 0x6B155CB7)          # creation
            + struct.pack(">H", len(NODE_NAME))
            + NODE_NAME
        )
    else:
        body = (
            b"n"
            + struct.pack(">H", 5)
            + struct.pack(">I", 0x0007499C)
            + struct.pack(">I", CHALLENGE)
            + NODE_NAME
        )
    return frame(body)


def digest(challenge: int) -> bytes:
    # Erlang dist_util gen_digest: MD5(cookie ++ integer_to_list(challenge)).
    return hashlib.md5(COOKIE.encode() + str(challenge).encode()).digest()


def dist(conn):
    try:
        conn.settimeout(10)
        rd = Reader(conn)
        name = rd.frame()
        if not name or name[:1] not in (b"n", b"N"):
            return
        if name[:1] == b"n":
            flags = struct.unpack(">I", name[3:7])[0] if len(name) >= 7 else 0
        else:
            flags = struct.unpack(">Q", name[1:9])[0] & 0xFFFFFFFF if len(name) >= 9 else 0
        if OTP != "22" and flags & MANDATORY_OTP25 != MANDATORY_OTP25:
            conn.sendall(frame(b"snot_allowed"))
            return
        version6 = OTP != "22" and (name[:1] == b"N" or flags & DFLAG_HANDSHAKE_23)
        status = frame(b"sok")
        chal = challenge_frame(version6)
        if SPLIT:
            conn.sendall(status)
            time.sleep(1)
            conn.sendall(chal)
        else:
            conn.sendall(status + chal)
        reply = rd.frame()
        if version6 and name[:1] == b"n":
            # an 'n' client on a version 6 node owes the complement first
            if not reply or reply[:1] != b"c" or len(reply) != 9:
                return
            reply = rd.frame()
        if not reply or reply[:1] != b"r" or len(reply) != 21:
            return
        client_challenge = struct.unpack(">I", reply[1:5])[0]
        if reply[5:] != digest(CHALLENGE):
            return  # wrong cookie: a real node closes without an ack
        conn.sendall(frame(b"a" + digest(client_challenge)))
        time.sleep(0.5)
    except OSError:
        pass
    finally:
        conn.close()


def echo(conn):
    try:
        conn.settimeout(10)
        while True:
            data = conn.recv(4096)
            if not data:
                return
            conn.sendall(data)
    except OSError:
        pass
    finally:
        conn.close()


def epmd(conn):
    try:
        conn.settimeout(5)
        req = Reader(conn).frame()
        if req == b"n":  # NAMES_REQ
            conn.sendall(
                struct.pack(">I", EPMD_PORT)
                + f"name couchdb at port {DIST_PORT}\n".encode()
            )
    except OSError:
        pass
    finally:
        conn.close()


def listen(port, handler):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handler, args=(conn,), daemon=True).start()


def main():
    threading.Thread(target=listen, args=(EPMD_PORT, epmd), daemon=True).start()
    listen(DIST_PORT, echo if ECHO else dist)


if __name__ == "__main__":
    main()
