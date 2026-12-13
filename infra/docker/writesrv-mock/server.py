#!/usr/bin/env python3
"""Minimal writesrv mock.

vuln:    reads the request frame, replies 512 zero bytes (no marker echo).
patched: closes the connection without a reply.
echo:    mirrors the received frame back.
"""
import os
import socket
import threading

MODE = os.environ.get("WRITESRV_MODE", "patched")
PORT = int(os.environ.get("WRITESRV_PORT", "2401"))


def handle(conn):
    try:
        conn.settimeout(5)
        data = b""
        while len(data) < 1041:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        if MODE == "vuln":
            conn.sendall(b"\0" * 512)
        elif MODE == "echo":
            conn.sendall(data)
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
