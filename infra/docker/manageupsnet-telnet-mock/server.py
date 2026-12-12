#!/usr/bin/env python3
"""ManageUPSnet card Telnet console mock (raw TCP on 23, no HTTP/HTTPS).

Greeting "ManageUPSnet ... User Name :", then "Password :". After a good login the card prints the
UPS identity ("UPS Name:", "UPS Model:") and a menu.

MUPS_MODE
  vuln       admin:admin logs in.
  patched    default password changed: admin:admin is refused ("Invalid Password").
  acceptall  a honeypot that accepts ANY password — the feed's control must suppress the finding.
MUPS_HOSTNAME  greeting product name (default "ManageUPSnet"); another value fails the product gate.
MUPS_SLOW_GREETING=1  the greeting arrives ~2.5 s after the connect.
TELNET_PORT    listening port (default 23).
"""
import os
import socket
import threading
import time

MODE = os.environ.get("MUPS_MODE", "patched")
NAME = os.environ.get("MUPS_HOSTNAME", "ManageUPSnet")
SLOW = os.environ.get("MUPS_SLOW_GREETING", "0") == "1"
PORT = int(os.environ.get("TELNET_PORT", "23"))

MENU = (b"\r\nUPS Name: NOCTIS-UPS\r\nUPS Model: Smart-UPS 1500\r\nFirmware: 6.9.1\r\n"
        b"\r\n1- UPS Status\r\n2- Settings\r\n3- Logout\r\n> ")


def read_line(conn, echo=True):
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
            break
        if c in (0x0D, 0x00):
            continue
        buf.append(c)
    if echo:
        conn.sendall(bytes(buf) + b"\r\n")
    return buf.decode("latin-1")


def ok(user, password):
    if MODE == "acceptall":
        return True
    return MODE == "vuln" and user == "admin" and password == "admin"


def handle(conn):
    try:
        if SLOW:
            time.sleep(2.5)
        conn.sendall(("\r\n%s Telnet Interface\r\n\r\nUser Name :" % NAME).encode())
        while True:
            user = read_line(conn)
            if user is None:
                return
            conn.sendall(b"Password  :")
            password = read_line(conn, echo=False)
            if password is None:
                return
            if ok(user.strip(), password.strip()):
                break
            conn.sendall(b"\r\nInvalid Password\r\n\r\nUser Name :")
        conn.sendall(MENU)
        while True:
            line = read_line(conn)
            if line is None:
                return
            conn.sendall(b"> ")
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
