#!/usr/bin/env python3
"""Alcatel Speed Touch Home/Pro ADSL modem — Telnet console with a blank
password (CVE-2001-1424).

Firmware KHDSAA.108 / .132 / .133 / .134 ships with no password: at the
"User : " prompt an empty user name (Enter) logs straight into the CLI, which
prints the "ALCATEL ADSL MODEM" banner and the "=>" prompt. `ip config` shows
the IP stack settings, among them "Firewalling off" when the protection that
keeps the console unreachable from the WAN/DSL side is not enabled.

SPEEDTOUCH_MODE
  vuln            no password: empty user -> CLI; ip config: Firewalling off.
  vuln_fw_on      same, but ip config shows Firewalling on (still a blank
                  password: the console is reachable from the LAN side).
  vuln_password   "SpeedTouch (<MAC>)" + "Password : " prompt ~1 s after the
                  user name (after the first read ended); the empty (default)
                  password is accepted. The banner comes in two parts 0.6 s
                  apart and ip config output ~1.5 s late (slow CLI).
  vuln_no_ipconfig  no password, but `ip config` is not understood
                  ("Unknown command") -> login-only proof.
  patched         a password is set: the empty password is refused
                  ("Invalid password") and "User : " is asked again.
  echo            not this device: "User : " greeting, then every line is
                  echoed back with a "=>" prompt (must stay clean).

SPEEDTOUCH_GREETING_DELAY=<s>  wait that long between the Telnet option
                  negotiation and the "User : " prompt (any mode).
"""
import os
import socket
import threading
import time

MODE = os.environ.get("SPEEDTOUCH_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
GREETING_DELAY = float(os.environ.get("SPEEDTOUCH_GREETING_DELAY", "0"))

IAC = 0xFF
NEGOTIATION = bytes([IAC, 0xFB, 1, IAC, 0xFB, 3])  # WILL ECHO, WILL SGA
MAC = "00-90-D0-18-5F-7E"

BANNER = (
    b"\r\n\r\n"
    b"                  ______  ALCATEL ADSL MODEM\r\n"
    b"              ___/_____/\\\r\n"
    b"             /         /\\\\  Version 3.2\r\n"
    b"       _____/__       /  \\\\\r\n"
    b"     _/       /\\_____/___ \\  Copyright (c) 1999-2000, Alcatel\r\n"
    b"    //       /  \\       /\\ \\\r\n"
    b"\r\n=>"
)


def ip_config(fw):
    return (
        "\r\nForwarding on\r\n"
        "Firewalling %s\r\n"
        "Sendports on\r\n"
        "Redirects on\r\n"
        "Sourceroute on\r\n"
        "Netbroadcasts off\r\n"
        "ttl=64 fraglimit=32 defragmode=normal addrcheck=dynamic\r\n"
        "\r\n=>" % fw
    ).encode()


def read_line(conn, echo=True):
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
        if c in (0x0A, 0x0D):
            conn.settimeout(0.05)
            try:
                conn.recv(1)  # swallow the LF / NUL of a CR LF / CR NUL pair
            except (socket.timeout, OSError):
                pass
            conn.settimeout(None)
            if echo:
                conn.sendall(b"\r\n")
            return buf.decode("latin-1")
        if c == 0x00:
            continue
        buf.append(c)
        if echo:
            conn.sendall(bytes([c]))


def cli(conn, fw, slow=False, ipconfig=True):
    if slow:
        half = len(BANNER) // 2
        conn.sendall(BANNER[:half])
        time.sleep(0.6)
        conn.sendall(BANNER[half:])
    else:
        conn.sendall(BANNER)
    while True:
        line = read_line(conn)
        if line is None:
            return
        cmd = line.strip()
        if cmd in ("exit", "quit", "logout"):
            return
        if slow:
            time.sleep(1.5)
        if not cmd:
            conn.sendall(b"\r\n=>")
        elif cmd == "ip config" and ipconfig:
            conn.sendall(ip_config(fw))
        else:
            conn.sendall(b"\r\nUnknown command.\r\n=>")


def login(conn, password_prompt):
    """Returns True when the (empty) credentials are accepted."""
    conn.sendall(b"User : ")
    if read_line(conn) is None:
        return False
    if not password_prompt:
        return True
    if password_prompt == "blank":
        time.sleep(1.0)  # prompt after the first read ended
    conn.sendall(("SpeedTouch (%s)\r\nPassword : " % MAC).encode())
    pw = read_line(conn, echo=False)
    if pw is None:
        return False
    return password_prompt == "blank" and pw == ""


def handle(conn):
    try:
        conn.sendall(NEGOTIATION)
        if GREETING_DELAY:
            time.sleep(GREETING_DELAY)
        if MODE == "echo":
            conn.sendall(b"User : ")
            while True:
                line = read_line(conn, echo=False)
                if line is None:
                    return
                conn.sendall(line.encode("latin-1") + b"\r\n=>")
        if MODE == "patched":
            for _ in range(3):
                if login(conn, "set"):
                    return
                time.sleep(0.3)
                conn.sendall(b"\r\nInvalid password\r\n\r\n")
            return
        if MODE == "vuln_password":
            if login(conn, "blank"):
                cli(conn, "off", slow=True)
            return
        if login(conn, None):
            cli(conn, "on" if MODE == "vuln_fw_on" else "off",
                ipconfig=MODE != "vuln_no_ipconfig")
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
