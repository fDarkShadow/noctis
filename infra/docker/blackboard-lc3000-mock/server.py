#!/usr/bin/env python3
"""Blackboard LC3000 laundry reader Telnet console mock (default password).

The console greets with "Blackboard LC3000", asks "Enter Password" and, for the right password,
prints a command menu that lists showconfig, ipreboot ... Pure protocol simulation: no
subprocess, no file I/O. Every password received is logged to stderr.

LC3000_MODE
  vuln       the factory password "IPrdr4U" opens the menu; any other password re-prompts.
  patched    the password was changed: "IPrdr4U" is rejected like any other.
  acceptall  a honeypot / broken console that opens the menu for ANY password (the feed's random
             password control must suppress the finding).
  other      a different device: greeting and prompt do not name Blackboard LC3000 (the password
             must never be sent).
LC3000_SLOW=1: the greeting is sent ~1.5 s after the connection.
"""
import os
import socket
import sys
import threading
import time

MODE = os.environ.get("LC3000_MODE", "patched")
SLOW = os.environ.get("LC3000_SLOW", "0") == "1"
PORT = int(os.environ.get("TELNET_PORT", "23"))
PASSWORD = "IPrdr4U"
IAC = 0xFF

if MODE == "other":
    GREETING = b"\r\nGeneric Device Console\r\nEnter Password: "
else:
    GREETING = b"\r\nBlackboard LC3000 Laundry Reader\r\nEnter Password: "
MENU = (b"\r\nCommands:\r\n  help\r\n  showconfig\r\n  setconfig\r\n  ipreboot\r\n  logout\r\n> ")


def read_line(conn):
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        c = b[0]
        if c == IAC:
            rest = conn.recv(2)
            if len(rest) < 2:
                return None
            continue
        if c in (0x0A, 0x0D):
            if not buf:
                continue
            break
        buf.append(c)
    return buf.decode("utf-8", "replace")


def handle(conn):
    try:
        if SLOW:
            time.sleep(1.5)
        conn.sendall(GREETING)
        while True:
            pw = read_line(conn)
            if pw is None:
                return
            print("password received: %r" % pw, file=sys.stderr, flush=True)
            if MODE == "acceptall" or (MODE == "vuln" and pw == PASSWORD):
                conn.sendall(MENU)
                while True:
                    cmd = read_line(conn)
                    if cmd is None or cmd == "logout":
                        return
                    conn.sendall(b"\r\n> ")
            conn.sendall(b"\r\nWrong password\r\nEnter Password: ")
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
