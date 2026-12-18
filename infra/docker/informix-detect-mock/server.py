#!/usr/bin/env python3
"""IBM Informix SQLI (TCP 9088) mock.

IFXD_MODE:
  vuln     / answers the sqlexec login frame with a length-prefixed reply carrying IEEEI and lsrvinfx
  badlen   / same reply with a wrong length word (must not be reported)
  patched  / accepts the connection and closes it without a reply
  other    / answers with an unrelated text greeting
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("IFXD_MODE", "patched")
PORT = int(os.environ.get("IFXD_PORT", "9088"))


def informix_reply():
    body = b"\x00\x00\x00\x00 IEEEI lsrvinfx IBM Informix Dynamic Server 14.10 \x00"
    return struct.pack(">H", len(body) + 2) + body


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(2048)
        if MODE == "vuln" and b"sqlexec" in data:
            c.sendall(informix_reply())
        elif MODE == "badlen" and b"sqlexec" in data:
            c.sendall(informix_reply() + b"x")
        elif MODE == "other":
            c.sendall(b"220 hello IEEEI lsrvinfx\r\n")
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
