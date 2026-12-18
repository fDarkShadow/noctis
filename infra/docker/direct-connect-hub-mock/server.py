#!/usr/bin/env python3
"""Direct Connect (NMDC) hub mock.

DC_MODE:
  vuln     / greets every client with "$Lock <challenge> Pk=<hub>|"
  patched  / accepts the connection and closes it without a greeting
  other    / greets with an unrelated text banner
"""
import os
import socket
import threading

MODE = os.environ.get("DC_MODE", "patched")
PORT = int(os.environ.get("DC_PORT", "411"))


def handle(c):
    try:
        c.settimeout(5)
        if MODE == "vuln":
            c.sendall(b"$Lock EXTENDEDPROTOCOLABCABCABCABCABCABC Pk=NoctisHub|")
            c.recv(64)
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
