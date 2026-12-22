#!/usr/bin/env python3
"""Mock of the Sunway ForceControl NetServer (TCP 8800).

  SUN_MODE=vuln     : a request whose first 1024 bytes are 'A' and that ends with
                      08 00 00 00 00 00 00 00 ff ff ff ff "crashes" the service: the listening
                      socket is closed for SUN_DOWN seconds (default 60), then it comes back.
  SUN_MODE=patched  : the same request is read and the connection closed; the service stays up.
  SUN_MODE=restart  : like vuln but the service is back after SUN_DOWN (default 1 s).
  SUN_PORT / P      : listen port (default 8800).
Nothing else is ever answered.
"""
import os
import socket
import threading
import time

MODE = os.environ.get("SUN_MODE", "patched")
PORT = int(os.environ.get("P") or os.environ.get("SUN_PORT") or 8800)
DOWN = float(os.environ.get("SUN_DOWN") or (1 if MODE == "restart" else 60))
TRAILER = bytes.fromhex("0800000000000000ffffffff")


def listen():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(8)
    return s


def handle(conn):
    conn.settimeout(2)
    data = b""
    try:
        while len(data) < 1036:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    conn.close()
    return data.startswith(b"A" * 1024) and data.endswith(TRAILER)


def main():
    srv = listen()
    while True:
        conn, _ = srv.accept()
        if handle(conn) and MODE in ("vuln", "restart"):
            srv.close()
            time.sleep(DOWN)
            srv = listen()


if __name__ == "__main__":
    main()
