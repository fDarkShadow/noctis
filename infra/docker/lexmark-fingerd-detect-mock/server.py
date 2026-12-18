#!/usr/bin/env python3
"""Lexmark printer finger daemon (TCP 79) mock.

FINGERD_MODE:
  vuln     / answers an empty query with a Lexmark printer description
  patched  / accepts the connection and closes it without a reply
  other    / answers with another vendor's printer description
"""
import os
import socket
import threading

MODE = os.environ.get("FINGERD_MODE", "patched")
PORT = int(os.environ.get("FINGERD_PORT", "79"))


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(256)
        if MODE == "vuln" and data.strip() == b"":
            c.sendall(b"Printer Type: Lexmark X463de\r\nPrint Job Status: No Job\r\nDisplay: Ready\r\n")
        elif MODE == "other" and data:
            c.sendall(b"Printer Type: Other Corp P100\r\nDisplay: Ready\r\n")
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
