#!/usr/bin/env python3
"""Pirelli AGE mB (microBusiness) router Telnet mock — default accounts
admin/microbusiness and user/password.

The router answers Telnet with option negotiation and a "USER: " prompt, then
"PASSWORD: ". A correct pair opens the management menu, whose first entry is
"Configuration". A wrong pair prints "Login incorrect" and the router hangs up
(the next attempt needs a new connection).

PIRELLI_MODE
  vuln        admin/microbusiness accepted (user/password refused).
  user        only user/password accepted (the admin password was changed).
  patched     both passwords changed: every login is refused.
  accept_any  a broken console / honeypot that opens the menu for ANY
              password — must stay clean (the random-password control is
              accepted too).

PIRELLI_SLOW_GREETING=1   "USER: " is sent ~1.5 s after connect.
PIRELLI_SILENT_CLOSE=1    a wrong password closes the connection without any
                          message (no "Login incorrect", no new prompt).
PIRELLI_ONE_CONNECTION=1  only the first login session is served; later
                          connections are accepted and closed at once, so the
                          control login cannot run (lower-confidence finding).
                          The slot is taken on the first user name, not on
                          accept, so a bare port probe does not use it up.
"""
import os
import socket
import threading
import time

MODE = os.environ.get("PIRELLI_MODE", "patched")
SLOW_GREETING = os.environ.get("PIRELLI_SLOW_GREETING", "0") == "1"
SILENT_CLOSE = os.environ.get("PIRELLI_SILENT_CLOSE", "0") == "1"
ONE_CONNECTION = os.environ.get("PIRELLI_ONE_CONNECTION", "0") == "1"
PORT = int(os.environ.get("TELNET_PORT", "23"))

IAC = 0xFF
NEGOTIATION = bytes([IAC, 0xFB, 0x01, IAC, 0xFB, 0x03])  # WILL ECHO, WILL SGA

ACCOUNTS = {
    "vuln": {("admin", "microbusiness")},
    "user": {("user", "password")},
    "patched": set(),
}

MENU = (
    b"\r\n\r\n"
    b"        Pirelli AGE mB - microBusiness Router\r\n"
    b"        ==================================\r\n\r\n"
    b"        1. Configuration\r\n"
    b"        2. Status\r\n"
    b"        3. Diagnostics\r\n"
    b"        4. Save and Reboot\r\n"
    b"        0. Logout\r\n\r\n"
    b"        Select: "
)

_lock = threading.Lock()
_slot_taken = False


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


def menu(conn):
    conn.sendall(MENU)
    while True:
        line = read_line(conn, echo="plain")
        if line is None or line.strip() == "0":
            return
        conn.sendall(MENU)


def accepted(user, pw):
    if MODE == "accept_any":
        return True
    return (user, pw) in ACCOUNTS.get(MODE, set())


def handle(conn):
    global _slot_taken
    try:
        conn.sendall(NEGOTIATION)
        if SLOW_GREETING:
            time.sleep(1.5)
        conn.sendall(b"\r\nUSER: ")
        user = read_line(conn, echo="plain")
        if user is None:
            return
        if ONE_CONNECTION:
            with _lock:
                if _slot_taken:
                    return
                _slot_taken = True
        conn.sendall(b"PASSWORD: ")
        pw = read_line(conn, echo="*")
        if pw is None:
            return
        time.sleep(0.2)
        if accepted(user.strip(), pw):
            menu(conn)
            return
        if not SILENT_CLOSE:
            conn.sendall(b"\r\nLogin incorrect\r\n")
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
