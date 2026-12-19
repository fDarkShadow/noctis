#!/usr/bin/env python3
"""Napster-protocol server (TCP 6699) mock.

NAPSTER_MODE:
  vuln     greets with "1", ignores "GET", answers "GET /" with "FILE NOT SHARED"
  patched  accepts the connection and sends nothing
  chatty   greets with "1" but answers every line (bare GET gets a reply) -> not Napster
  echo     echoes every line, no greeting
  noshare  greets with "1", never answers "GET /"
"""
import os
import socket
import threading

MODE = os.environ.get("NAPSTER_MODE", "patched")
PORT = int(os.environ.get("NAPSTER_PORT", "6699"))


def handle(c):
    try:
        c.settimeout(8)
        if MODE in ("vuln", "chatty", "noshare"):
            c.sendall(b"1")
        buf = b""
        while True:
            d = c.recv(512)
            if not d:
                break
            buf += d
            while b"\r\n" in buf:
                line, buf = buf.split(b"\r\n", 1)
                if MODE == "echo":
                    c.sendall(line + b"\r\n")
                elif MODE == "chatty":
                    c.sendall(b"ERROR\r\n")
                elif MODE == "vuln" and line == b"GET /":
                    c.sendall(b"FILE NOT SHARED\r\n")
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
