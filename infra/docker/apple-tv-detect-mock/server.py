#!/usr/bin/env python3
"""Apple TV DAAP service (TCP 3689) mock.

ATV_MODE
  vuln     / answers with "DAAP-Server: iTunes/11.0 (OS X)"
  patched  / answers with an unrelated web server header
  other    / answers with a DAAP-Server header of a plain iTunes (no "OS X")
"""
import os
import socket
import threading

MODE = os.environ.get("ATV_MODE", "patched")
PORT = int(os.environ.get("ATV_PORT", "3689"))
HDR = {"vuln": "DAAP-Server: iTunes/11.0 (OS X)\r\n", "other": "DAAP-Server: iTunes/12.1 (Windows)\r\n"}.get(MODE, "Server: nginx\r\n")


def handle(c):
    try:
        c.settimeout(5)
        c.recv(4096)
        body = b"<html></html>"
        c.sendall(b"HTTP/1.1 200 OK\r\n" + HDR.encode() + b"Content-Type: text/html\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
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
