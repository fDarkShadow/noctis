#!/usr/bin/env python3
"""Zebra (ZebraNet) print server Telnet configuration utility mock.

ZEBRA_MODE
  vuln     password 1234 opens the configuration menu; any other password is refused
  patched  every password is refused
  nopass   the utility shows the menu to any password (the control must keep it clean)
  other    not a Zebra utility: plain "Password:" prompt
"""
import os
import socket
import threading

MODE = os.environ.get("ZEBRA_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
IAC = 0xFF
MENU = (b"\r\n1) Show Configuration/Status\r\n2) Specify Print Server IP Address\r\n"
        b"3) TCP Connection Configuration\r\n4) Restore to Factory Defaults\r\n> ")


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
        if MODE == "other":
            conn.sendall(b"\r\nPassword: ")
        else:
            conn.sendall(b"\r\nZebraNet Internal Wired PS Configuration Utility\r\n"
                         b"Type your password. Press Enter when finished.\r\n")
        while True:
            pw = read_line(conn)
            if pw is None:
                return
            if MODE == "nopass" or (MODE == "vuln" and pw.strip() == "1234"):
                conn.sendall(MENU)
                return
            conn.sendall(b"\r\nWrong password.\r\nType your password. Press Enter when finished.\r\n")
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
