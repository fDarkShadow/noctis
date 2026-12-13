#!/usr/bin/env python3
"""MongoDB legacy wire-protocol mock for the local.startup_log exposure check (OP_QUERY / OP_REPLY).

MONGO_MODE
  vuln     OP_QUERY on local.startup_log is answered with an OP_REPLY holding the startup log document
  auth     the server requires authentication: OP_REPLY with a "$err" document (not authorized for query ...)
  modern   the server no longer speaks the legacy opcodes: the connection is closed without a reply
  anyreply replies to any frame with a fixed OP_REPLY that holds the markers but answers another request id
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("MONGO_MODE", "auth")
PORT = int(os.environ.get("MONGO_PORT", "27017"))
OP_QUERY = 2004


def cstr(s):
    return s.encode() + b"\x00"


def e_str(k, v):
    vb = v.encode() + b"\x00"
    return b"\x02" + cstr(k) + struct.pack("<i", len(vb)) + vb


def bson(*elems):
    body = b"".join(elems) + b"\x00"
    return struct.pack("<i", len(body) + 4) + body


def op_reply(doc, response_to):
    body = struct.pack("<iqii", 8, 0, 0, 1) + doc
    return struct.pack("<iiii", 16 + len(body), 7, response_to, 1) + body


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        c = conn.recv(n - len(buf))
        if not c:
            return None
        buf += c
    return buf


def handle(conn):
    try:
        head = recv_exact(conn, 16)
        if not head:
            return
        length, req_id, _, opcode = struct.unpack("<iiii", head)
        rest = recv_exact(conn, length - 16) or b""
        if opcode != OP_QUERY or MODE == "modern":
            return
        if b"local.startup_log" not in rest:
            return
        if MODE == "vuln":
            doc = bson(e_str("hostname", "mongo-host"), e_str("gitVersion", "0123456789abcdef"), e_str("sysInfo", "Linux x86_64"))
            conn.sendall(op_reply(doc, req_id))
        elif MODE == "auth":
            conn.sendall(op_reply(bson(e_str("$err", "not authorized for query on local.startup_log")), req_id))
        elif MODE == "anyreply":
            doc = bson(e_str("hostname", "mongo-host"), e_str("gitVersion", "0123456789abcdef"))
            conn.sendall(op_reply(doc, req_id ^ 0x01010101))
    except OSError:
        pass
    finally:
        conn.close()


if __name__ == "__main__":
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
