#!/usr/bin/env python3
"""Raptor Firewall web proxy mock (raw TCP, no HTTPS variant).

RFW_MODE:
  vuln     answers a malformed request with the "Simple, Secure Web Server 1.0" error page
  patched  answers with a generic 400 page
  other    answers every request with another product's page (must stay clean)
RFW_PORT (default 80): listening port
"""
import os
import socket
import threading

MODE = os.environ.get("RFW_MODE", "patched")
PORT = int(os.environ.get("RFW_PORT", "80"))


def reply(body):
    return ("HTTP/1.0 400 Bad Request\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body)).encode()


def handle(c):
    try:
        c.settimeout(5)
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 4096:
            chunk = c.recv(1024)
            if not chunk:
                break
            data += chunk
        if MODE == "vuln":
            c.sendall(reply("<html><body><h1>Bad Request</h1><hr>Simple, Secure Web Server 1.0</body></html>"))
        elif MODE == "other":
            c.sendall(reply("<html><body>nginx</body></html>"))
        else:
            c.sendall(reply("<html><body>Bad Request</body></html>"))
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
