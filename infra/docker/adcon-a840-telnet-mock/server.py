#!/usr/bin/env python3
"""Adcon A840 Telemetry Gateway Telnet console mock.

ADCON_MODE
  vuln     adv/addvantage and root/840sw reach the console; TYPE answers "A840 OK", uname -a "Linux a840"
  patched  every login is refused with "Login incorrect"
  anypass  any password reaches the console (the control must keep it clean)
  other    not an A840: the greeting says "device login:"
"""
import os
import socket
import threading

MODE = os.environ.get("ADCON_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
IAC = 0xFF
ACCOUNTS = {"adv": "addvantage", "root": "840sw"}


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
        greeting = b"a840 login: " if MODE != "other" else b"device login: "
        conn.sendall(b"\r\n" + greeting)
        while True:
            user = read_line(conn)
            if user is None:
                return
            conn.sendall(b"Password: ")
            pw = read_line(conn)
            if pw is None:
                return
            ok = MODE == "anypass" or (MODE == "vuln" and ACCOUNTS.get(user.strip()) == pw.strip())
            if not ok:
                conn.sendall(b"\r\nLogin incorrect\r\n\r\n" + greeting)
                continue
            conn.sendall(b"\r\nAdcon Telemetry emu3ap\r\n> ")
            while True:
                cmd = read_line(conn)
                if cmd is None:
                    return
                cmd = cmd.strip()
                if cmd == "TYPE":
                    conn.sendall(b"A840 OK\r\n> ")
                elif cmd == "uname -a":
                    conn.sendall(b"Linux a840 2.4.20 #1 armv4l\r\n> ")
                else:
                    conn.sendall(b"unknown command\r\n> ")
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
