#!/usr/bin/env python3
"""CA ARCserve Backup for Laptops and Desktops server mock (TCP 1900).

ARCSERVE_MODE:
  vuln     answers the "rxrGetServerVersion" request with a length-prefixed version line
  patched  closes the connection without a reply
  echo     sends the request back unchanged
  banner   an unrelated service on the port: answers with an SSH banner that carries a version number
ARCSERVE_PORT: listening port (default 1900)
"""
import os
import socket
import threading

MODE = os.environ.get("ARCSERVE_MODE", "patched")
PORT = int(os.environ.get("ARCSERVE_PORT", "1900"))


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(4096)
        if MODE == "echo":
            c.sendall(data)
        elif MODE == "banner":
            c.sendall(b"SSH-2.0-OpenSSH_9.5.1\r\n")
        elif MODE == "vuln" and b"rxrGetServerVersion" in data:
            c.sendall(b"0000000007r11.5.2\n")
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
