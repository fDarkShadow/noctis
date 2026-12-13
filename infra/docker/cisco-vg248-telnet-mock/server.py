#!/usr/bin/env python3
"""Cisco VG248 Telnet console mock (blank password, no CVE).

VG248_MODE:
  vuln     the text-mode main menu is shown on connect, no login
  patched  the console asks for a password
VG248_SLOW_GREETING=1: the greeting follows the Telnet negotiation after ~1.5 s.
"""
import os
import socket
import threading
import time

MODE = os.environ.get("VG248_MODE", "patched")
SLOW = os.environ.get("VG248_SLOW_GREETING", "0") == "1"
PORT = int(os.environ.get("TELNET_PORT", "23"))

NEGOTIATION = bytes([0xFF, 0xFB, 0x01, 0xFF, 0xFB, 0x03])  # WILL ECHO, WILL SGA
MENU = (
    b"\r\n Cisco VG248 Analog Phone Gateway\r\n\r\n"
    b" Main menu\r\n"
    b"   1) Configure\r\n"
    b"   2) Display\r\n"
    b"   3) Upgrade\r\n"
    b"   4) Exit\r\n\r\n Selection: "
)
LOGIN = b"\r\nPassword: "


def handle(conn):
    try:
        conn.sendall(NEGOTIATION)
        if SLOW:
            time.sleep(1.5)
        conn.sendall(MENU if MODE == "vuln" else LOGIN)
        conn.settimeout(10)
        while conn.recv(1024):
            pass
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
