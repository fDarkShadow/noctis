#!/usr/bin/env python3
"""rsync daemon (TCP 873) mock.

RSYNC_MODE:
  vuln     / greets with "@RSYNCD: 31.0"
  patched  / accepts the connection and sends nothing
  other    / greets like an SSH server (another service, must not be reported)
  denied   / refuses with "You are not welcome to use rsync from ..." (reported)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("RSYNC_MODE", "patched")
PORT = int(os.environ.get("RSYNC_PORT", "873"))


def handle(c):
    try:
        c.settimeout(5)
        if MODE == "vuln":
            c.sendall(b"@RSYNCD: 31.0\n")
        elif MODE == "denied":
            c.sendall(b"You are not welcome to use rsync from 192.0.2.1\n")
        elif MODE == "other":
            c.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        else:
            time.sleep(6)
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
