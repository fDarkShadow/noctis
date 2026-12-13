#!/usr/bin/env python3
"""Minimal POP2 mock for the cleartext-login check (raw TCP, no HTTP).

POP2_MODE:
  vuln     greeting "+ POP2 ..." (POP2 server)
  patched  POP3 greeting "+OK ..." (no POP2 service)
  silent   accepts the connection and sends nothing (must stay clean)
"""
import os
import socket
import threading

MODE = os.environ.get("POP2_MODE", "patched")
PORT = int(os.environ.get("POP2_PORT", "109"))
GREETING = {"vuln": b"+ POP2 noctis v4.46 server ready\r\n", "patched": b"+OK noctis POP3 ready\r\n"}.get(MODE, b"")


def handle(conn):
    try:
        if GREETING:
            conn.sendall(GREETING)
        conn.settimeout(15)
        while conn.recv(1024):
            pass
    except OSError:
        pass
    finally:
        conn.close()


def main():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
