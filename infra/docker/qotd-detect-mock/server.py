#!/usr/bin/env python3
"""Quote of the Day (TCP 17) mock.

QOTD_MODE:
  vuln     / sends a quotation followed by its author
  patched  / accepts the connection and sends nothing
  other    / greets like an SSH server (another service, must not be reported)
  nofortune/ sends the "fortune: not found" message (reported)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("QOTD_MODE", "patched")
PORT = int(os.environ.get("QOTD_PORT", "17"))


def handle(c):
    try:
        c.settimeout(5)
        if MODE == "vuln":
            c.sendall(b'"Imagination is more important than knowledge."\r\n   Albert Einstein (1879-1955)\r\n')
        elif MODE == "nofortune":
            c.sendall(b"/usr/games/fortune: not found\n")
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
