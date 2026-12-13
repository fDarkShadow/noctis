#!/usr/bin/env python3
"""Intelbras NCLOUD 300 router Telnet login mock — default account root/cary.

INTELBRAS_MODE
  vuln     root/cary opens a BusyBox shell banner; any other login or password is refused.
  patched  the factory password is refused (Login incorrect).
  accept   not this product: every login/password pair gets the BusyBox banner (honeypot).
  other    no Password: prompt, the service answers every line with a generic message.
"""
import os
import socket
import threading

MODE = os.environ.get("INTELBRAS_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
IAC, WILL, DO = 0xFF, 0xFB, 0xFD
NEGOTIATION = bytes([IAC, WILL, 1, IAC, WILL, 3, IAC, DO, 24])
SHELL = (b"\r\n\r\nBusyBox v1.12.1 (2017-03-01 10:00:00 CST) built-in shell (ash)\r\n"
         b"Enter 'help' for a list of built-in commands.\r\n\r\n# ")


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
        conn.sendall(NEGOTIATION + b"\r\nncloud300 login: ")
        while True:
            user = read_line(conn)
            if user is None:
                return
            if MODE == "other":
                conn.sendall(b"\r\nunsupported\r\nncloud300 login: ")
                continue
            conn.sendall(b"\r\nPassword: ")
            pw = read_line(conn)
            if pw is None:
                return
            ok = MODE == "accept" or (MODE == "vuln" and user.strip() == "root" and pw.strip() == "cary")
            if ok:
                conn.sendall(SHELL)
                return
            conn.sendall(b"\r\nLogin incorrect\r\nncloud300 login: ")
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
