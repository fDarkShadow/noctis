#!/usr/bin/env python3
"""ClamAV clamd (TCP 3310) mock.

CLAMD_MODE:
  vuln     / answers VERSION with a ClamAV banner
  patched  / accepts the connection and closes it without a reply
  other    / answers with an unrelated text reply
"""
import os
import socket
import threading

MODE = os.environ.get("CLAMD_MODE", "patched")
PORT = int(os.environ.get("CLAMD_PORT", "3310"))


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(256)
        if MODE == "vuln" and data in (b"VERSION\n", b"nVERSION\n"):
            c.sendall(b"ClamAV 0.103.8/26953/Fri Dec 15 08:30:02 2023\n")
        elif MODE == "other" and data:
            c.sendall(b"ERROR: unknown command\n")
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
