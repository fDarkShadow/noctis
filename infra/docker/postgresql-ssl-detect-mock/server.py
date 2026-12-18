#!/usr/bin/env python3
"""PostgreSQL SSLRequest (TCP 5432) mock.

PGSSL_MODE:
  vuln: answers the SSLRequest with "S" (TLS accepted)
  patched: answers the SSLRequest with "N" (TLS refused)
  other: sends an SSH greeting and ignores input (another service)
  silent: accepts the connection and never answers
"""
import os
import socket
import threading
import time

MODE = os.environ.get("PGSSL_MODE", "patched")
PORT = int(os.environ.get("PGSSL_PORT", "5432"))
SSL_REQUEST = bytes.fromhex("0000000804d2162f")


def handle(c):
    try:
        c.settimeout(5)
        if MODE == "other":
            c.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
            time.sleep(5)
            return
        data = c.recv(8) if MODE != "silent" else b""
        if MODE == "silent":
            time.sleep(6)
        elif data == SSL_REQUEST:
            c.sendall(b"S" if MODE == "vuln" else b"N")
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
