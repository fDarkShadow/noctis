#!/usr/bin/env python3
"""Minimal WebSphere ORB (GIOP) mock on TCP 9100.

GIOP_MODE:
  vuln     - answers a GIOP request with a GIOP reply that names "IBM WebSphere Application Server - ND <GIOP_VERSION>" (default 9.0.5.7)
  patched  - no ORB behind the port: reads the request, sends nothing
  echo     - echoes everything it receives (the echo has no "WebSphere": must not be reported)
  other    - a GIOP reply of another ORB (no "WebSphere"): must not be reported
"""
import os, socket, threading
MODE = os.environ.get("GIOP_MODE", "patched")
PORT = int(os.environ.get("GIOP_PORT", "9100"))
VERSION = os.environ.get("GIOP_VERSION", "9.0.5.7")


def giop_reply(text):
    body = b"\x00\x00\x00\x05\x00\x00\x00\x00" + b"\x00\x00\x00" + bytes([len(text) + 1]) + text + b"\x00"
    return b"GIOP\x01\x00\x00\x01" + len(body).to_bytes(4, "big") + body


def handle(c):
    try:
        c.settimeout(5)
        req = c.recv(4096)
        if MODE == "vuln" and req[:4] == b"GIOP":
            c.sendall(giop_reply(b"IDL:omg.org/CORBA/OBJECT_NOT_EXIST:1.0 IBM WebSphere Application Server - ND " + VERSION.encode()))
        elif MODE == "other" and req[:4] == b"GIOP":
            c.sendall(giop_reply(b"IDL:omg.org/CORBA/OBJECT_NOT_EXIST:1.0 some other ORB"))
        elif MODE == "echo" and req:
            c.sendall(req)
    except OSError:
        pass
    finally:
        c.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
