#!/usr/bin/env python3
"""OSSIM server sensor port mock (TCP 40001, no CVE).

OSSIM_MODE
  vuln     answers 'connect id="N" type="sensor"' with 'ok id="N"'
  fixed    always answers 'ok id="1"' (must not be reported)
  patched  closes the connection without a reply
  other    another service: answers every request with an HTTP error
  silent   accepts the connection and sends nothing
OSSIM_PORT  listening port (default 40001)
"""
import os
import re
import socket
import threading
import time

MODE = os.environ.get("OSSIM_MODE", "patched")
PORT = int(os.environ.get("OSSIM_PORT", "40001"))


def handle(conn):
    try:
        conn.settimeout(10)
        if MODE == "patched":
            return
        if MODE == "silent":
            time.sleep(12)
            return
        data = conn.recv(4096)
        if not data:
            return
        m = re.match(rb'connect id="(\d+)" type="sensor"\n', data)
        if MODE == "other":
            conn.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
        elif MODE == "fixed":
            conn.sendall(b'ok id="1"\n')
        elif m:
            conn.sendall(b'ok id="' + m.group(1) + b'"\n')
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
