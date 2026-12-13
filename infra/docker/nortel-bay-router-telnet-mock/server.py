#!/usr/bin/env python3
"""Nortel Networks (Bay Networks) router Telnet login mock — passwordless "User" account.

NORTELBAY_MODE
  vuln     login "User" is accepted without a password and answered with the "$" prompt;
           any other login gets "Login incorrect" and a new "Login:".
  patched  every login (User included) is followed by "Password:" then "Login incorrect".
  echo     not this product: a reflector with a Bay Networks banner that answers every line with "$".
  other    not Bay Networks: a plain "Login:" service whose User account is open.
"""
import os
import socket
import threading

MODE = os.environ.get("NORTELBAY_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
IAC, WILL, DO = 0xFF, 0xFB, 0xFD
NEGOTIATION = bytes([IAC, WILL, 1, IAC, WILL, 3, IAC, DO, 24])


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
        name = b"Bay Networks" if MODE != "other" else b"Generic Router"
        conn.sendall(NEGOTIATION + b"\r\n" + name + b" BCC Router\r\n\r\nLogin: ")
        while True:
            line = read_line(conn)
            if line is None:
                return
            user = line.strip()
            if MODE == "echo":
                conn.sendall(b"\r\n$ ")
            elif MODE in ("vuln", "other") and user == "User":
                conn.sendall(b"\r\n$ ")
            else:
                conn.sendall(b"Password: ")
                if read_line(conn) is None:
                    return
                conn.sendall(b"\r\nLogin incorrect\r\n\r\nLogin: ")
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
