#!/usr/bin/env python3
"""pcAnywhere data service (TCP 5631) mock.

PCA_MODE:
  vuln     / answers four NUL bytes with a "Please press <Enter>..." greeting
  patched  / accepts the connection and closes it without a reply
  other    / answers with an unrelated text greeting
"""
import os
import socket
import threading

MODE = os.environ.get("PCA_MODE", "patched")
PORT = int(os.environ.get("PCA_PORT", "5631"))


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(64)
        if MODE == "vuln" and data.startswith(b"\x00\x00\x00\x00"):
            c.sendall(b"\x00\x00\x00\x00Please press <Enter>...\r\n")
        elif MODE == "other":
            c.sendall(b"220 hello\r\n")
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
