#!/usr/bin/env python3
"""Sybase TDS listener mock (TCP 5000).

SYBASE_LISTEN_MODE:
  vuln     / reads the 512-byte login and answers with a TDS error reply carrying "Login failed."
  patched  / closes the connection without a reply
  other    / answers with a fixed banner (another service, must not be reported)
  echo     / sends back what it receives (a reflector must not be reported)
"""
import os
import socket
import threading

MODE = os.environ.get("SYBASE_LISTEN_MODE", "patched")
PORT = int(os.environ.get("SYBASE_PORT", "5000"))
TEXT = b"Login failed.\n"
REPLY = bytes([0x04, 0x01, 0x00, 8 + 1 + len(TEXT), 0x00, 0x00, 0x01, 0x00, 0xAA]) + TEXT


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
