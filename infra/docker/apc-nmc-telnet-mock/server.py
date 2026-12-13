#!/usr/bin/env python3
"""APC Network Management Card Telnet console mock.

APC_MODE
  vuln     apc/apc and device/apc open the console (banner names American Power Conversion)
  patched  those logins are refused
  anylogin any account and password open the console (the random-login control must keep it clean)
"""
import os
import socket
import threading

MODE = os.environ.get("APC_MODE", "patched")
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


def handle(conn):
    try:
        conn.sendall(b"\r\nUser Name : ")
        while True:
            user = read_line(conn)
            if user is None:
                return
            conn.sendall(b"\r\nPassword  : ")
            pw = read_line(conn)
            if pw is None:
                return
            if MODE == "anylogin" or (MODE == "vuln" and user.strip() in ("apc", "device") and pw.strip() == "apc"):
                conn.sendall(b"\r\nAmerican Power Conversion Network Management Card\r\n> ")
                while read_line(conn) is not None:
                    conn.sendall(b"> ")
                return
            conn.sendall(b"\r\nUser Name : ")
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
