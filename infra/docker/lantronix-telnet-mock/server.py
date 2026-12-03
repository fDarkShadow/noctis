#!/usr/bin/env python3
"""Lantronix device server Telnet console mock — CVE-2018-14018.

Lantronix device servers (MSS / ETS / LRS / UDS ...) expose a Telnet
"Local>" console: the greeting names the product and says
"Type HELP at the 'Local_2> ' prompt for assistance.", then "Username> " takes
any name (it is not authenticated) and drops into the unprivileged
"Local_2> " prompt. `set privileged` asks "Password> "; the factory privileged
password is "system", and once accepted the prompt becomes "Local_2>> " (the
">>" marks full administrator rights).

LANTRONIX_MODE
  vuln       factory configuration: `set privileged` + "system" -> "Local_2>> ";
             any other password is refused and the prompt stays "Local_2> ".
  patched    the privileged password was changed: "system" is refused like any
             other wrong password.
  acceptall  a honeypot / broken console that grants ">>" for ANY password —
             not this vulnerability; the feed's random-password control must
             suppress the finding.

LANTRONIX_SLOW_GREETING=1: the IAC negotiation goes out at once but the banner
and "Username> " prompt only ~1.5 s later, so they miss the scanner's first read.

LANTRONIX_SINGLE_SESSION=1: only the first Telnet connection gets the console;
every later one is closed at once (a device whose few console ports are taken),
so the feed's random-password control cannot run and it must fall back to the
unconfirmed login finding (QoD 75).
"""
import os
import socket
import threading
import time

MODE = os.environ.get("LANTRONIX_MODE", "patched")
SLOW_GREETING = os.environ.get("LANTRONIX_SLOW_GREETING", "0") == "1"
SINGLE_SESSION = os.environ.get("LANTRONIX_SINGLE_SESSION", "0") == "1"
PORT = int(os.environ.get("TELNET_PORT", "23"))
PRIV_PASSWORD = "system"

IAC, WILL = 0xFF, 0xFB
# WILL ECHO, WILL SUPPRESS-GO-AHEAD (character mode, the server echoes).
NEGOTIATION = bytes([IAC, WILL, 1, IAC, WILL, 3])
GREETING = (
    b"\r\n\r\nMSS100 Version V3.6/3(990906)\r\n"
    b"Type HELP at the 'Local_2> ' prompt for assistance.\r\n\r\nUsername> "
)


def read_line(conn, echo):
    """Read one line, dropping IAC sequences; echo typed bytes like the console."""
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
            conn.settimeout(0.05)  # swallow the rest of CRLF / CR NUL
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
        if echo:
            conn.sendall(bytes([c]))
    return buf.decode("latin-1")


def password_ok(password):
    if MODE == "acceptall":
        return True
    return MODE == "vuln" and password == PRIV_PASSWORD


def handle(conn):
    privileged = False
    try:
        conn.sendall(NEGOTIATION)
        if SLOW_GREETING:
            time.sleep(1.5)
        conn.sendall(GREETING)
        if read_line(conn, echo=True) is None:
            return
        while True:
            conn.sendall(b"Local_2>> " if privileged else b"Local_2> ")
            line = read_line(conn, echo=True)
            if line is None:
                return
            cmd = line.strip().lower()
            if cmd in ("logout", "lo", "exit"):
                conn.sendall(b"Local -010- Session 1 disconnected.\r\n")
                return
            if cmd in ("set privileged", "set priv", "su"):
                conn.sendall(b"Password> ")
                password = read_line(conn, echo=False)
                if password is None:
                    return
                conn.sendall(b"\r\n")
                if password_ok(password):
                    privileged = True
                else:
                    conn.sendall(b"Local -713- Privileged password invalid\r\n")
            elif cmd in ("set noprivileged", "set nopriv"):
                privileged = False
            elif cmd:
                conn.sendall(b"Local -701- Unknown command\r\n")
    except OSError:
        pass
    finally:
        conn.close()


if __name__ == "__main__":
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    served = 0
    while True:
        c, _ = srv.accept()
        served += 1
        if SINGLE_SESSION and served > 1:
            c.close()
            continue
        threading.Thread(target=handle, args=(c,), daemon=True).start()
