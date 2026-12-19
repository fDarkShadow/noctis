#!/usr/bin/env python3
"""Gnutella servent detection mock (raw TCP, port 6346).

GNUD_MODE:
  vuln     answers GNUTELLA CONNECT/0.4 with "GNUTELLA OK"
  http     no Gnutella handshake; HTTP reply with "Server: BearShare" header
  page     HTTP reply whose body (not headers) mentions Gnutella
  patched  accepts the connection, sends nothing
  echo     echoes what it receives
"""
import os
import socket
import threading

MODE = os.environ.get("GNUD_MODE", "patched")
PORT = int(os.environ.get("GNUD_PORT", "6346"))


def handle(c):
    try:
        c.settimeout(5)
        d = c.recv(1024)
        if not d:
            return
        if MODE == "echo":
            c.sendall(d)
        elif MODE == "vuln" and d.startswith(b"GNUTELLA CONNECT/0.4"):
            c.sendall(b"GNUTELLA OK\n\n")
        elif MODE == "vuln" and d.startswith(b"GET "):
            c.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        elif MODE == "http" and d.startswith(b"GET "):
            c.sendall(b"HTTP/1.1 200 OK\r\nServer: BearShare 5.2\r\nContent-Length: 2\r\n\r\nOK")
        elif MODE == "page" and d.startswith(b"GET "):
            body = b"<html>About Gnutella and BearShare</html>"
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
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
