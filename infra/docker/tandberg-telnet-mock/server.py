#!/usr/bin/env python3
"""Tandberg video device Telnet console mock (default password "TANDBERG").

The console asks "Password:"; the right password is answered "OK" and a command shell follows (the
mock knows `ifconfig`). Pure protocol simulation: no subprocess, no file I/O.

TANDBERG_MODE
  vuln       the factory password "TANDBERG" is accepted (OK); any other password is rejected.
  patched    the password was changed: "TANDBERG" is rejected like any other.
  acceptall  a honeypot / broken console that answers OK to ANY password (the feed's random
             password control must suppress the finding).
  nocmd      "TANDBERG" is accepted but ifconfig prints no interface data (no proof -> clean).
  other      a different device: it asks "Username:" instead of "Password:" (never gets a password).
TANDBERG_SLOW=1: the prompt is sent ~1.5 s after the connection.
"""
import os
import socket
import threading
import time

MODE = os.environ.get("TANDBERG_MODE", "patched")
SLOW = os.environ.get("TANDBERG_SLOW", "0") == "1"
PORT = int(os.environ.get("TELNET_PORT", "23"))
PASSWORD = "TANDBERG"
IAC = 0xFF

GREETING = b"\r\nUsername: " if MODE == "other" else b"\r\nTANDBERG Codec\r\nPassword: "
IFCONFIG = (b"eth0      Link encap:Ethernet  HWaddr 00:50:60:AA:BB:CC\r\n"
            b"          inet addr:192.168.1.20  Bcast:192.168.1.255  Mask:255.255.255.0\r\n")


def read_line(conn):
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        c = b[0]
        if c == IAC:
            if len(conn.recv(2)) < 2:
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
            if MODE == "other":
                conn.sendall(b"\r\nUsername: ")
                continue
            if MODE == "acceptall" or (MODE in ("vuln", "nocmd") and pw == PASSWORD):
                conn.sendall(b"\r\nOK\r\n")
                while True:
                    cmd = read_line(conn)
                    if cmd is None or cmd == "exit":
                        return
                    if cmd == "ifconfig" and MODE != "nocmd":
                        conn.sendall(IFCONFIG + b"OK\r\n")
                    else:
                        conn.sendall(b"ERROR: unknown command\r\n")
            conn.sendall(b"\r\nAuthentication failed\r\nPassword: ")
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
