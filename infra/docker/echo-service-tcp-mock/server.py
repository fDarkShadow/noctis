#!/usr/bin/env python3
"""Echo service (TCP) mock.

ECHO_MODE:
  vuln     / sends back what it receives
  patched  / closes the connection without a reply
  other    / answers with a fixed banner instead of the received bytes
"""
import os
import socket
import threading

MODE = os.environ.get("ECHO_MODE", "patched")
PORT = int(os.environ.get("ECHO_PORT", "7"))


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(512)
        if MODE == "vuln" and data:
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
