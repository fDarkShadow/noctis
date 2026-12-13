#!/usr/bin/env python3
"""Silex USB device server Telnet console mock.

SILEX_MODE
  vuln     users "root" and "access" log in with an empty password; other names are refused.
  patched  every user needs a password that the empty line does not satisfy.
  anyuser  not this bug: any user name logs in (the feed's random-user control must keep it clean).
"""
import os
import socket
import threading

MODE = os.environ.get("SILEX_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))


def read_line(conn):
    buf = b""
    while b"\n" not in buf:
        d = conn.recv(256)
        if not d:
            return None
        buf += d
    return buf.split(b"\n")[0].strip().decode("latin1")


def handle(conn):
    try:
        conn.settimeout(10)
        conn.sendall(b"\r\nsilex SX-3000GB USB device server\r\n\r\nlogin: ")
        user = read_line(conn)
        if user is None:
            return
        ok = MODE == "anyuser" or (MODE == "vuln" and user in ("root", "access"))
        conn.sendall(b"\r\n" + user.encode("latin1") + b" needs password to login\r\n")
        if read_line(conn) is None:
            return
        if ok:
            conn.sendall(b"\r\nUser " + user.encode("latin1") + b" logged in.\r\n")
        else:
            conn.sendall(b"\r\nLogin incorrect\r\n")
        try:
            conn.recv(256)
        except Exception:
            pass
    except Exception:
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
