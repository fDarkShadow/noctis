#!/usr/bin/env python3
"""xteld detection mock (raw TCP, port 1313).

XTEL_MODE:
  vuln     answers the opening frame with a service list (frame, ack 0x83, frame, ack 0x82, 0x82)
  empty    daemon with no authorised service: answers 0x82 at once
  patched  accepts the connection, sends nothing
  echo     echoes what it receives
"""
import os
import socket
import threading

MODE = os.environ.get("XTEL_MODE", "patched")
PORT = int(os.environ.get("XTEL_PORT", "1313"))


def frame(s):
    return bytes([len(s)]) + s


def handle(c):
    try:
        c.settimeout(5)
        d = c.recv(1024)
        if not d:
            return
        if MODE == "echo":
            c.sendall(d)
            while True:
                d = c.recv(1024)
                if not d:
                    break
                c.sendall(d)
        elif MODE == "empty":
            c.sendall(b"\x82")
        elif MODE == "vuln":
            c.sendall(frame(b"annuaire"))
            if c.recv(1) == b"\x83":
                c.sendall(frame(b"minitel.example.org 3611"))
                c.recv(1)
                c.sendall(b"\x82")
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
