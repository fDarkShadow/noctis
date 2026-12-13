#!/usr/bin/env python3
"""Aastra IP telephone VxWorks Telnet login mock — hardcoded admin account.

AASTRA_MODE
  vuln     admin / [M]qozn~ reaches the "->" prompt; any other login gets "Login incorrect"
  patched  every login is refused with "Login incorrect"
  anypass  not this behaviour: any password reaches the "->" prompt (the control must keep it clean)
  other    not a VxWorks console: plain "login:" greeting, hardcoded account accepted
"""
import os
import socket
import threading

MODE = os.environ.get("AASTRA_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
IAC = 0xFF
SECRET = "[M]qozn~"


def read_line(conn):
    buf = []
    while True:
        b = conn.recv(1)
        if not b:
            return None
        c = b[0]
        if c == IAC:
            if not conn.recv(2):
                return None
            continue
        if c in (0x0A, 0x0D):
            conn.settimeout(0.05)
            try:
                conn.recv(1)
            except (socket.timeout, OSError):
                pass
            conn.settimeout(None)
            return "".join(buf)
        if c:
            buf.append(chr(c))


def handle(conn):
    try:
        greeting = b"VxWorks login: " if MODE != "other" else b"Device login: "
        conn.sendall(b"\r\n\r\n" + greeting)
        while True:
            user = read_line(conn)
            if user is None:
                return
            conn.sendall(b"Password: ")
            pw = read_line(conn)
            if pw is None:
                return
            ok = (MODE in ("vuln", "other") and user.strip() == "admin" and pw.strip() == SECRET) or MODE == "anypass"
            if ok:
                conn.sendall(b"\r\n\r\n-> ")
            else:
                conn.sendall(b"\r\nLogin incorrect\r\n\r\n" + greeting)
    except OSError:
        pass
    finally:
        conn.close()


if __name__ == "__main__":
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
