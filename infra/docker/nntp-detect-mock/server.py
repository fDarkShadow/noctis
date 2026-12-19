#!/usr/bin/env python3
"""NNTP news server mock (TCP 119, no CVE).

NNTP_MODE
  vuln     greets with "200 ... posting allowed" and answers QUIT with 205
  patched  closes the connection without a reply
  other    another service: answers every request with an HTTP error
  noposting greets with "201 ... posting prohibited" (also a finding)
  denied   greets with "502 access denied" (no finding)
  silent   accepts the connection and sends nothing
NNTP_PORT  listening port (default 119)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("NNTP_MODE", "patched")
PORT = int(os.environ.get("NNTP_PORT", "119"))


def handle(conn):
    try:
        conn.settimeout(10)
        if MODE == "patched":
            return
        if MODE == "silent":
            time.sleep(8)
            return
        if MODE == "vuln":
            conn.sendall(b"200 news.example.org InterNetNews NNRP server ready (posting ok)\r\n")
        elif MODE == "noposting":
            conn.sendall(b"201 news.example.org InterNetNews NNRP server ready (no posting)\r\n")
        elif MODE == "denied":
            conn.sendall(b"502 access denied\r\n")
        while True:
            data = conn.recv(4096)
            if not data:
                return
            if MODE == "other":
                conn.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
            elif data.startswith(b"QUIT"):
                conn.sendall(b"205 closing connection\r\n")
                return
            else:
                conn.sendall(b"500 command not recognized\r\n")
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
