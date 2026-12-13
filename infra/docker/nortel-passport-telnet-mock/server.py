#!/usr/bin/env python3
"""Nortel Passport Telnet console mock — default passwords.

PASSPORT_MODE:
  vuln       the default accounts (PASSPORT_ACCOUNTS, default "rwa:rwa") log in; anything else answers "Access failure"
  patched    every login answers "Access failure"
  acceptall  honeypot: any login is accepted — the random-password control must suppress the finding
PASSPORT_GREETING  banner product name (default "Passport 8600"); "Otherbox" shows the product gate
"""
import os
import socket
import threading

MODE = os.environ.get("PASSPORT_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
GREETING = os.environ.get("PASSPORT_GREETING", "Passport 8600")
_acc = os.environ.get("PASSPORT_ACCOUNTS", "rwa:rwa")
ACCOUNTS = dict(p.split(":", 1) for p in _acc.split(",") if ":" in p)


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
            return buf.decode("latin-1").strip("\r\n ")
        buf.append(c)


def handle(conn):
    try:
        conn.sendall(("\r\n%s\r\nLogin: " % GREETING).encode())
        while True:
            user = read_line(conn)
            if user is None:
                return
            conn.sendall(b"Password: ")
            pw = read_line(conn)
            if pw is None:
                return
            ok = MODE == "acceptall" or (MODE == "vuln" and ACCOUNTS.get(user) == pw)
            if ok:
                conn.sendall(b"\r\nWelcome to the Passport console\r\nPassport> ")
                while read_line(conn) is not None:
                    conn.sendall(b"Passport> ")
                return
            conn.sendall(b"\r\nAccess failure\r\nLogin: ")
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
