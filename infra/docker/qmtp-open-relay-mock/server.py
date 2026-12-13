#!/usr/bin/env python3
"""QMTP / QMQP mock (raw TCP, netstring protocol).

QMTP_MODE
  vuln      accepts a well-formed QMTP message ("Kok 1 qp 1234"); a malformed frame is closed without a reply
  patched   a well-formed message is refused ("Drelaying denied", permanent failure)
  blanket   answers "Kok" to any bytes (the malformed-frame control must catch it)
QMTP_PORT   listen port, default 209; port 628 behaves as QMQP (one outer netstring, plain recipient netstrings)
"""
import os
import socket
import threading

MODE = os.environ.get("QMTP_MODE", "patched")
PORT = int(os.environ.get("QMTP_PORT", "209"))


def netstr_reply(text):
    return ("%d:%s," % (len(text), text)).encode()


def read_netstring(buf):
    i = buf.find(b":")
    if i <= 0 or not buf[:i].isdigit():
        return None
    n = int(buf[:i])
    end = i + 1 + n
    if len(buf) < end + 1 or buf[end:end + 1] != b",":
        return None
    return buf[i + 1:end], buf[end + 1:]


def well_formed(data):
    if PORT == 628:  # QMQP: ns( ns(message) ns(sender) ns(rcpt) ... )
        r = read_netstring(data)
        if r is None or r[1]:
            return False
        body = read_netstring(r[0])
        if body is None:
            return False
        sender = read_netstring(body[1])
        return sender is not None and read_netstring(sender[1]) is not None
    body = read_netstring(data)  # QMTP package: ns(message) ns(sender) ns( ns(rcpt) ... )
    if body is None:
        return False
    sender = read_netstring(body[1])
    if sender is None:
        return False
    rcpts = read_netstring(sender[1])
    return rcpts is not None and read_netstring(rcpts[0]) is not None


def handle(conn):
    try:
        conn.settimeout(3)
        data = b""
        try:
            while True:
                c = conn.recv(4096)
                if not c:
                    break
                data += c
                if len(data) > 0 and (well_formed(data) or len(data) > 8192):
                    break
        except socket.timeout:
            pass
        if MODE == "blanket":
            conn.sendall(netstr_reply("Kok 1 qp 1"))
        elif well_formed(data):
            if MODE == "vuln":
                conn.sendall(netstr_reply("Kok 1 qp 1234"))
            else:
                conn.sendall(netstr_reply("Drelaying denied"))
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
