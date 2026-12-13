#!/usr/bin/env python3
"""Novell LDAP root DSE mock on TCP 389 (raw). LDAP_MODE: vuln (null-base search answered with Novell LDAP Server
identity) | patched (a plain refusal) | static (a generic OpenLDAP reply, no Novell strings)."""
import os
import socket
import threading

MODE = os.environ.get("LDAP_MODE", "patched")
PORT = int(os.environ.get("LDAP_PORT", "389"))


def entry(text):
    body = b"\x02\x01\x02\x64" + bytes([len(text) + 2]) + b"\x04" + bytes([len(text)]) + text
    return b"\x30" + bytes([len(body)]) + body


def handle(c):
    try:
        c.settimeout(5)
        d = c.recv(4096)
        if d.startswith(b"\x30"):
            if MODE == "vuln":
                c.sendall(entry(b"Novell eDirectory LDAP Server for NDS, Version 8.8 host1"))
            elif MODE == "static":
                c.sendall(entry(b"OpenLDAP root DSE"))
            else:
                c.sendall(bytes.fromhex("300c02010265070a013c04000400"))
    except Exception:
        pass
    finally:
        c.close()


def main():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
