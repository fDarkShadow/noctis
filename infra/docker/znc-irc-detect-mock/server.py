#!/usr/bin/env python3
"""ZNC IRC listener mock (TCP 6667, no CVE).

ZNC_MODE
  vuln     answers USER with ":irc.znc.in NOTICE AUTH :*** Looking up your hostname..." then "Password required"
  patched  an IRC server of another kind (no irc.znc.in)
  other    not IRC: answers with an HTTP error
  silent   accepts the connection and sends nothing
ZNC_PORT  listening port (default 6667)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("ZNC_MODE", "patched")
PORT = int(os.environ.get("ZNC_PORT", "6667"))


def handle(conn):
    try:
        conn.settimeout(10)
        if MODE == "silent":
            time.sleep(8)
            return
        data = conn.recv(4096)
        if not data:
            return
        if MODE == "vuln":
            conn.sendall(b":irc.znc.in NOTICE AUTH :*** Looking up your hostname...\r\n"
                         b":irc.znc.in 464 USER :Password required\r\n")
        elif MODE == "patched":
            conn.sendall(b":irc.example.org 461 * USER :Not enough parameters\r\n")
        else:
            conn.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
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
