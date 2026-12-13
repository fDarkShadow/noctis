#!/usr/bin/env python3
"""Minimal LDAP mock for the NTDS information check.

Answers one searchRequest frame:
vuln:    searchResEntry holding "NTDS Settings" + searchResultDone success.
patched: searchResultDone operationsError(1) only.
echo:    sends the received frame back unchanged.
"""
import os
import socket
import threading

MODE = os.environ.get("LDAPNTDS_MODE", "patched")
PORT = int(os.environ.get("LDAP_PORT", "389"))


def done(code: int) -> bytes:
    content = bytes([0x0A, 0x01, code, 0x04, 0x00, 0x04, 0x00])
    body = bytes([0x02, 0x01, 0x01, 0x65, len(content)]) + content
    return bytes([0x30, len(body)]) + body


def entry() -> bytes:
    dn = b"CN=NTDS Settings,CN=DC01,CN=Servers"
    content = bytes([0x04, len(dn), ]) + dn + bytes([0x30, 0x00])
    body = bytes([0x02, 0x01, 0x01, 0x64, len(content)]) + content
    return bytes([0x30, len(body)]) + body


REPLY = {"vuln": entry() + done(0), "patched": done(1)}.get(MODE, done(1))


def handle(conn):
    try:
        conn.settimeout(5)
        data = conn.recv(1024)
        conn.sendall(data if MODE == "echo" else REPLY)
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
