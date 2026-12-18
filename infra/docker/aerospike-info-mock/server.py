#!/usr/bin/env python3
"""Aerospike info service (TCP 3003) mock.

AS_MODE:
  vuln     / answers "version" with an Aerospike banner
  patched  / accepts the connection and closes it without a reply
  other    / answers with an unrelated text reply
"""
import os
import socket
import threading

MODE = os.environ.get("AS_MODE", "patched")
PORT = int(os.environ.get("AS_PORT", "3003"))


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(256)
        if MODE == "vuln" and data.strip() == b"version":
            c.sendall(b"Aerospike Community Edition build 5.7.0.7\n")
        elif MODE == "other" and data:
            c.sendall(b"ERROR: unknown command\n")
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
