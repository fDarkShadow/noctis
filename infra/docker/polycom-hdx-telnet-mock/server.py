#!/usr/bin/env python3
"""Polycom HDX Telnet console mock.

POLYCOM_MODE
  open       no password: "Polycom Command Shell" answers commands straight away.
  pass       "Welcome to ViewStation" + "Password:"; the default password (POLYCOM_PASS,
             default admin) opens the shell, others get "password incorrect" and a new prompt.
  patched    password console, no default password works.
  blanket    password console that accepts ANY password (honeypot / broken login).
  other      a plain BusyBox login, not a Polycom: the product gate must skip it.
"""
import os
import socket
import threading

MODE = os.environ.get("POLYCOM_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
PASSWORD = os.environ.get("POLYCOM_PASS", "admin")
IAC = bytes([255, 251, 1, 255, 251, 3])
WHOAMI = (b"Hi, my name is: Noctis Room\r\nHere is what I know about myself:\r\n"
          b"Model: HDX 9004\r\nSoftware Version: 3.0.5\r\n")


def read_line(conn):
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        c = b[0]
        if c == 0xFF:
            conn.recv(2)
            continue
        if c == 0x0A:
            return buf.decode("latin-1")
        if c not in (0x0D, 0x00):
            buf.append(c)


def shell(conn):
    while True:
        line = read_line(conn)
        if line is None:
            return
        cmd = line.strip()
        if cmd == "whoami":
            conn.sendall(WHOAMI)
        elif cmd:
            conn.sendall(b"error: command not found\r\n")


def handle(conn):
    try:
        conn.sendall(IAC)
        if MODE == "other":
            conn.sendall(b"\r\notherbox login: ")
            read_line(conn)
            conn.sendall(b"Password: ")
            read_line(conn)
            conn.sendall(b"\r\nLogin incorrect\r\notherbox login: ")
            return
        if MODE == "open":
            conn.sendall(b"Polycom Command Shell\r\nCopyright (C) Polycom Inc.\r\n\r\n")
            shell(conn)
            return
        conn.sendall(b"\r\nWelcome to ViewStation\r\n\r\nPassword: ")
        while True:
            pw = read_line(conn)
            if pw is None:
                return
            if MODE == "blanket" or (MODE == "pass" and pw.strip() == PASSWORD):
                conn.sendall(b"\r\nPolycom Command Shell\r\n\r\n")
                shell(conn)
                return
            conn.sendall(b"\r\npassword incorrect\r\nPassword: ")
    except OSError:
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
