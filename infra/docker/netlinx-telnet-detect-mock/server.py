#!/usr/bin/env python3
"""AMX NetLinx controller Telnet (TCP 23) mock.

NLX_MODE:
  vuln     / greets with "Welcome to NetLinx v4.1.419" and answers "show system" with the system listing
  locked   / greets with the NetLinx banner but asks for a password (no system listing)
  patched  / accepts the connection and closes it without a greeting
  other    / greets with an unrelated Telnet banner
"""
import os
import socket
import threading

MODE = os.environ.get("NLX_MODE", "patched")
PORT = int(os.environ.get("NLX_PORT", "23"))


def handle(c):
    try:
        c.settimeout(5)
        if MODE in ("vuln", "locked"):
            c.sendall(b"\r\nWelcome to NetLinx v4.1.419 Copyright AMX LLC\r\n>")
            data = c.recv(256)
            if MODE == "vuln" and data.startswith(b"show system"):
                c.sendall(b"Local devices for system 1:\r\n  Device 0 NI-3100\r\n>")
            elif MODE == "locked" and data:
                c.sendall(b"Password:")
        elif MODE == "other":
            c.sendall(b"\r\nUser Access Verification\r\nUsername: ")
            c.recv(256)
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
