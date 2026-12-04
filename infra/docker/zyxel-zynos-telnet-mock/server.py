#!/usr/bin/env python3
"""ZyXEL ZyNOS router Telnet mock — CVE-1999-0571 (default password "1234").

ZyNOS routers (Prestige / P-660 / P-2602 …) answer Telnet with option
negotiation and a bare "Password: " prompt (no username). The factory password
is "1234". After a correct password the System Management Terminal (SMT) draws
its main menu ("Copyright (c) 1994 - 2005 ZyXEL Communications Corp.",
"<model> Main Menu", "Enter Menu Selection Number:"). Menu 24 opens "System
Maintenance" (read-only listing of sub-menus); ESC goes back; 99 exits. A wrong
password prints "Password: " again and the router hangs up after 3 attempts.

ZYXEL_MODE
  vuln     password "1234" accepted, SMT main menu.
  cli      password "1234" accepted, but the device prints only the copyright
           line and a "ras> " CLI prompt (no SMT menu, menu 24 unknown) — the
           feed must fall back to the NASL-level evidence (QoD 75).
  patched  password changed: "1234" is refused ("Password: " again).
  other    a non-ZyXEL Telnet service asking "Password: " that accepts 1234
           (no ZyXEL anywhere) — must stay clean.

ZYXEL_SLOW_GREETING=1: the "Password: " prompt is sent ~1.5 s after connect.
"""
import os
import socket
import threading
import time

MODE = os.environ.get("ZYXEL_MODE", "patched")
SLOW_GREETING = os.environ.get("ZYXEL_SLOW_GREETING", "0") == "1"
PORT = int(os.environ.get("TELNET_PORT", "23"))

IAC = 0xFF
NEGOTIATION = bytes([IAC, 0xFB, 0x01, IAC, 0xFB, 0x03])  # WILL ECHO, WILL SGA
PASSWORD = "1234"

COPYRIGHT = b"                 Copyright (c) 1994 - 2005 ZyXEL Communications Corp.\r\n"

MAIN_MENU = (
    b"\x1b[2J\x1b[H\r\n" + COPYRIGHT +
    b"                      Prestige 660HW-61 Main Menu\r\n\r\n"
    b"   Getting Started                      Advanced Management\r\n"
    b"     1. General Setup                     21. Filter Set Configuration\r\n"
    b"     2. WAN Backup Setup                  22. SNMP Configuration\r\n"
    b"     3. LAN Setup                         23. System Security\r\n"
    b"     4. Internet Access Setup             24. System Maintenance\r\n"
    b"                                          25. IP Routing Policy Setup\r\n"
    b"   Advanced Applications                  26. Schedule Setup\r\n"
    b"     11. Remote Node Setup\r\n"
    b"     12. Static Routing Setup\r\n"
    b"     15. NAT Setup\r\n"
    b"                                          99. Exit\r\n\r\n"
    b"                     Enter Menu Selection Number: "
)

MAINTENANCE_MENU = (
    b"\x1b[2J\x1b[H\r\n"
    b"                      Menu 24 - System Maintenance\r\n\r\n"
    b"           1.  System Status\r\n"
    b"           2.  System Information and Console Port Speed\r\n"
    b"           3.  Log and Trace\r\n"
    b"           4.  Diagnostic\r\n"
    b"           5.  Backup Configuration\r\n"
    b"           6.  Restore Configuration\r\n"
    b"           7.  Upload Firmware\r\n"
    b"           8.  Command Interpreter Mode\r\n"
    b"           9.  Call Control\r\n"
    b"           10. Time and Date Setting\r\n"
    b"           11. Remote Management\r\n\r\n"
    b"                     Enter Menu Selection Number: "
)

OTHER_SHELL = b"\r\nWelcome to the management console.\r\nconsole> "


def read_line(conn, echo):
    """Read one line, dropping IAC sequences. echo: None, "plain" or "*"."""
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        c = b[0]
        if c == IAC:
            if not conn.recv(2):
                return None
            continue
        if c == 0x1B:  # ESC alone is a complete "line" in the SMT
            return "\x1b"
        if c in (0x0A, 0x0D):
            conn.settimeout(0.05)
            try:
                conn.recv(1)
            except (socket.timeout, OSError):
                pass
            conn.settimeout(None)
            if echo:
                conn.sendall(b"\r\n")
            break
        if c == 0x00:
            continue
        buf.append(c)
        if echo == "plain":
            conn.sendall(bytes([c]))
        elif echo == "*":
            conn.sendall(b"*")
    return buf.decode("latin-1")


def smt(conn):
    conn.sendall(MAIN_MENU)
    while True:
        line = read_line(conn, echo="plain")
        if line is None:
            return
        sel = line.strip()
        if sel == "99":
            conn.sendall(b"\r\n")
            return
        if sel == "24":
            conn.sendall(MAINTENANCE_MENU)
        elif sel == "\x1b" or sel == "":
            conn.sendall(MAIN_MENU)
        else:
            conn.sendall(b"\r\n                     Enter Menu Selection Number: ")


def cli(conn):
    conn.sendall(b"\r\n" + COPYRIGHT + b"ras> ")
    while True:
        line = read_line(conn, echo="plain")
        if line is None or line.strip() in ("exit", "99"):
            return
        if line.strip():
            conn.sendall(b"Invalid command\r\n")
        conn.sendall(b"ras> ")


def handle(conn):
    try:
        conn.sendall(NEGOTIATION)
        if SLOW_GREETING:
            time.sleep(1.5)
        for _ in range(3):
            conn.sendall(b"\r\nPassword: ")
            pw = read_line(conn, echo="*")
            if pw is None:
                return
            time.sleep(0.2)
            if pw == PASSWORD and MODE in ("vuln", "cli", "other"):
                if MODE == "vuln":
                    smt(conn)
                elif MODE == "cli":
                    cli(conn)
                else:
                    conn.sendall(OTHER_SHELL)
                    while read_line(conn, echo="plain") is not None:
                        conn.sendall(b"console> ")
                return
        conn.sendall(b"\r\n")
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
