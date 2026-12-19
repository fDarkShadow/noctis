#!/usr/bin/env python3
"""TetriNET game server mock (TCP 31457, no CVE).

TETRINET_MODE
  vuln     answers the login frame (ends with 0xff) with playernum + winlist messages
  patched  closes the connection without a reply
  other    another service: answers every request with an HTTP error
  silent   accepts the connection and sends nothing
TETRINET_PORT  listening port (default 31457)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("TETRINET_MODE", "patched")
PORT = int(os.environ.get("TETRINET_PORT", "31457"))


def handle(conn):
    try:
        conn.settimeout(10)
        if MODE == "patched":
            return
        if MODE == "silent":
            time.sleep(8)
            return
        buf = b""
        while True:
            data = conn.recv(4096)
            if not data:
                return
            if MODE == "other":
                conn.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
                continue
            buf += data
            if b"\xff" in buf:
                buf = b""
                conn.sendall(b"playernum 1\xffwinlist p1;12 t2;7\xff")
    except OSError:
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
