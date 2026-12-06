#!/usr/bin/env python3
"""HP JetDirect Telnet configuration interface mock — CVE-1999-1061.

A JetDirect print server answers Telnet (TCP/23) with a banner, then a `>`
prompt. When no password is set the banner says "Password is not set" and the
`/` command prints the current settings ("JetDirect Telnet Configuration",
IP address, MAC address, firmware revision) to anyone; `?` prints the help.

JETDIRECT_MODE
  vuln       no password: banner "Password is not set", `/` shows the settings.
  patched    a password is set: "Enter username:" and no settings without login.
  acceptall  honeypot: every line is answered with the settings page — the
             feed's unknown-command control must suppress the finding.
  nosettings no password banner, but `/` prints nothing (prompt-only evidence).

JETDIRECT_ONE_CONNECTION=1: only the first session that sends a line is served,
later ones are closed (single-session print server) — the control cannot run,
so the finding drops to QoD 75. Restart the mock between scans.
JETDIRECT_SLOW_GREETING=1: the banner comes ~1.5 s after the connect.
"""
import os
import socket
import threading
import time

MODE = os.environ.get("JETDIRECT_MODE", "patched")
ONE = os.environ.get("JETDIRECT_ONE_CONNECTION", "0") == "1"
SLOW = os.environ.get("JETDIRECT_SLOW_GREETING", "0") == "1"
PORT = int(os.environ.get("TELNET_PORT", "23"))
SERVED = threading.Semaphore(1)

SETTINGS = (
    b"\r\n===JetDirect Telnet Configuration===\r\n"
    b"Firmware Rev.   : G.08.49\r\n"
    b"MAC Address     : 00:01:E6:3F:21:8A\r\n"
    b"Config By       : USER SPECIFIED\r\n"
    b"IP Address      : 192.168.1.50\r\n"
    b"Subnet Mask     : 255.255.255.0\r\n"
    b"Default Gateway : 192.168.1.1\r\n"
    b"Syslog Server   : Not Specified\r\n"
    b"Idle Timeout    : 90 Seconds\r\n"
    b"Set Cmnty Name  : Not Specified\r\n"
    b"Host Name       : NPI3F218A\r\n"
    b"DHCP Config     : Disabled\r\n"
    b"Passwd          : Not Specified\r\n"
    b"Telnet Config   : Enabled\r\n"
)


def read_line(conn):
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        if b == b"\n":
            return buf.decode("latin-1").strip()
        if b not in (b"\r", b"\x00"):
            buf += b


def handle(conn):
    try:
        if SLOW:
            time.sleep(1.5)
        if MODE == "patched":
            conn.sendall(b"HP JetDirect\r\nEnter username: ")
            while read_line(conn) is not None:
                conn.sendall(b"Password: ")
                if read_line(conn) is None:
                    return
                conn.sendall(b"Invalid password\r\nEnter username: ")
            return
        conn.sendall(
            b"HP JetDirect\r\nPassword is not set\r\n"
            b'Please type "?" for HELP, or "/" for current settings\r\n> '
        )
        first = True
        while True:
            line = read_line(conn)
            if line is None:
                return
            if first and ONE and not SERVED.acquire(blocking=False):
                return
            first = False
            if MODE == "acceptall" or (MODE == "vuln" and line == "/"):
                conn.sendall(SETTINGS + b"> ")
            elif line in ("quit", "exit"):
                return
            elif line == "?":
                conn.sendall(b"\r\nCommands: /  ?  quit\r\n> ")
            else:
                conn.sendall(b"\r\nInvalid command\r\n> ")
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
