#!/usr/bin/env python3
"""Obby collaborative editing server detected mock (TCP 6522).

OBBY_MODE:
  vuln     / answers with the obby_welcome greeting
  patched  / closes the connection without a reply
  other    / answers with a fixed banner (another service, must not be reported)
  echo     / sends back what it receives (a reflector must not be reported)
"""
import os
import socket
import threading

MODE = os.environ.get("OBBY_MODE", "patched")
PORT = int(os.environ.get("OBBY_PORT", "6522"))
REPLY = b"obby_welcome:1.0\r\n"


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(1024)
        if MODE == "vuln":
            c.sendall(REPLY)
        elif MODE == "echo" and data:
            c.sendall(data)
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
