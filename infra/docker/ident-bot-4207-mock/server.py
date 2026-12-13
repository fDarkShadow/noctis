#!/usr/bin/env python3
"""Fake ident (auth) server mock, TCP 113.

On each connection it reads one line and answers in the ident format "<ports> : USERID : <os> : <user>".

IDENTBOT_MODE:
  vuln     a fresh random user name on every connection (fake identd of an IRC bot)
  patched  a constant user name (a normal identd with a fixed owner)
  error    ERROR : NO-USER (a real identd refusing an unknown connection)
  silent   accepts the connection, sends nothing
"""
import os
import random
import socket
import string
import threading
import time

MODE = os.environ.get("IDENTBOT_MODE", "patched")
PORT = int(os.environ.get("IDENTBOT_PORT", "113"))


def handle(conn):
    try:
        conn.settimeout(3)
        try:
            conn.recv(1024)
        except OSError:
            pass
        if MODE == "vuln":
            user = "".join(random.choice(string.ascii_lowercase) for _ in range(8))
            conn.sendall(("0 , 0 : USERID : UNIX : %s\r\n" % user).encode())
        elif MODE == "patched":
            conn.sendall(b"0 , 0 : USERID : UNIX : daemon\r\n")
        elif MODE == "error":
            conn.sendall(b"0 , 0 : ERROR : NO-USER\r\n")
        time.sleep(0.2)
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
