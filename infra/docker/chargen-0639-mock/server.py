#!/usr/bin/env python3
"""Minimal chargen (RFC 864) mock on TCP 19 (CVE-1999-0639).

CHARGEN_MODE: vuln (endless rotating 72-character lines) | patched (accepts and closes, no data) |
banner (a plain FTP greeting: not a character generator)
"""
import os
import socket
import threading

MODE = os.environ.get("CHARGEN_MODE", "patched")
PORT = int(os.environ.get("CHARGEN_PORT", "19"))
CHARS = "".join(chr(c) for c in range(33, 127))


def stream(c):
    i = 0
    while True:
        line = "".join(CHARS[(i + k) % len(CHARS)] for k in range(72)) + "\r\n"
        c.sendall(line.encode())
        i += 1


def handle(c):
    try:
        c.settimeout(5)
        if MODE == "vuln":
            stream(c)
        elif MODE == "banner":
            c.sendall(b"220 ProFTPD Server ready.\r\n")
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
