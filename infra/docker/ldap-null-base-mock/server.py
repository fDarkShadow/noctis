#!/usr/bin/env python3
"""Minimal LDAP mock for the null-base check.

Answers one frame holding an anonymous bindRequest (message 1) and a searchRequest (message 2):
vuln:    bindResponse success + searchResultDone success.
patched: bindResponse protocolError(2) + searchResultDone operationsError(1).
catchall: bindResponse success, searchResultDone insufficientAccessRights(50).
"""
import os
import socket
import threading

MODE = os.environ.get("LDAPNB_MODE", "patched")
PORT = int(os.environ.get("LDAP_PORT", "389"))


def resp(msgid: int, app: int, code: int) -> bytes:
    content = bytes([0x0A, 0x01, code, 0x04, 0x00, 0x04, 0x00])
    body = bytes([0x02, 0x01, msgid, app, len(content)]) + content
    return bytes([0x30, len(body)]) + body


CODES = {"vuln": (0, 0), "patched": (2, 1), "catchall": (0, 50)}
BIND, DONE = CODES.get(MODE, CODES["patched"])
REPLY = resp(1, 0x61, BIND) + resp(2, 0x65, DONE)


def handle(conn):
    try:
        conn.settimeout(5)
        conn.recv(1024)
        conn.sendall(REPLY)
    except OSError:
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
