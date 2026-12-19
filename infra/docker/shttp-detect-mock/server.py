#!/usr/bin/env python3
"""Secure-HTTP (S-HTTP) server mock (no CVE).

The server answers the S-HTTP request line "Secure * Secure-HTTP/1.4" with a "Secure-HTTP/1.4 200 OK" status line.

SHTTP_MODE
  vuln     answers with "Secure-HTTP/1.4 200 OK"
  patched  accepts the connection and closes it without a reply
  other    answers with a plain HTTP "400 Bad Request" (an ordinary web server)
"""
import os
import socket
import threading

MODE = os.environ.get("SHTTP_MODE", "patched")
PORT = int(os.environ.get("SHTTP_PORT", "80"))


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(1024)
        if MODE == "vuln" and data.startswith(b"Secure * Secure-HTTP/"):
            c.sendall(b"Secure-HTTP/1.4 200 OK\r\nContent-Length: 0\r\n\r\n")
        elif MODE == "other":
            c.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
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
