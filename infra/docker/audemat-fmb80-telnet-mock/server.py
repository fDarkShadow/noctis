#!/usr/bin/env python3
"""Audemat FMB80 RDS encoder Telnet console mock.

AUDEMAT_MODE
  vuln     login required, root / root reaches the console ("Type HELP"), USER? answers Root
  patched  login required, root / root is refused
  open     no login at all: the console answers USER? with Root directly
  anypass  login required, any password is accepted (the random-password control must keep it clean)
"""
import os
import socket
import threading

MODE = os.environ.get("AUDEMAT_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
IAC = 0xFF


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


def console(conn):
    while True:
        cmd = read_line(conn)
        if cmd is None:
            return
        if cmd.strip() == "USER?":
            conn.sendall(b"Root\r\n> ")
        else:
            conn.sendall(b"Unknown command\r\n> ")


def handle(conn):
    try:
        if MODE == "open":
            conn.sendall(b"\r\nFMB80 RDS encoder\r\n> ")
            console(conn)
            return
        conn.sendall(b"\r\nFMB80 RDS encoder\r\nUser: ")
        while True:
            user = read_line(conn)
            if user is None:
                return
            conn.sendall(b"Password: ")
            pw = read_line(conn)
            if pw is None:
                return
            if MODE == "anypass" or (MODE == "vuln" and user.strip() == "root" and pw.strip() == "root"):
                conn.sendall(b"\r\nType HELP for the list of commands\r\n> ")
                console(conn)
                return
            conn.sendall(b"\r\nAccess denied\r\nUser: ")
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
