#!/usr/bin/env python3
"""TELESTAR / Imperial / Dabman internet radio Telnet mock — CVE-2019-13473.

The radios (Bobs Rock Radio, Dabman D10/i30, Imperial i110…i600) run an
undocumented BusyBox telnetd on 23 with the fixed account root:password.
Like the real units the greeting is IAC negotiation + "(none) login: " (no
hostname set) and every answer comes a little late.

TELESTAR_MODE
  vuln       firmware before the fix: root:password opens a BusyBox ash root
             shell (banner "BusyBox v1.x ... built-in shell (ash)"); every
             other password is rejected with "Login incorrect".
  patched    same login prompt, but root:password is rejected like any other
             wrong password (the account no longer has that password).
  acceptall  a honeypot / broken login that opens the shell for ANY password —
             not this vulnerability; the feed's random-password control must
             suppress the finding.

TELESTAR_SLOW_GREETING=1: telnetd's IAC negotiation goes out at once but the
"(none) login: " prompt only ~1.5 s later (slow /bin/login start on the radio),
so the prompt is not in the scanner's first read.

TELESTAR_NOEXEC=1 (vuln only): the shell banner and prompt appear but command
output never comes back (a slow / restricted shell) — the feed must then fall
back to the NASL's login-banner evidence (QoD 75) instead of the command proof.
"""
import os
import re
import socket
import threading
import time

MODE = os.environ.get("TELESTAR_MODE", "patched")
NOEXEC = os.environ.get("TELESTAR_NOEXEC", "0") == "1"
SLOW_GREETING = os.environ.get("TELESTAR_SLOW_GREETING", "0") == "1"
PORT = int(os.environ.get("TELNET_PORT", "23"))
USER, PASSWORD = "root", "password"

IAC, DO, WILL = 0xFF, 0xFD, 0xFB
# BusyBox telnetd negotiation: DO ECHO, DO NAWS, WILL ECHO, WILL SUPPRESS-GO-AHEAD.
NEGOTIATION = bytes([IAC, DO, 1, IAC, DO, 31, IAC, WILL, 1, IAC, WILL, 3])
SHELL_BANNER = (
    b"\r\n\r\nBusyBox v1.12.1 (2014-03-12 15:27:11 CST) built-in shell (ash)\r\n"
    b"Enter 'help' for a list of built-in commands.\r\n\r\n"
)
PROMPT = b"# "
ARITH = re.compile(r"\$\(\((\d+)\s*([+*])\s*(\d+)\)\)")


def read_line(conn, echo):
    """Read one line, dropping IAC sequences; echo typed bytes like telnetd."""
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
            # swallow the rest of CRLF / CR NUL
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
        if echo:
            conn.sendall(bytes([c]))
    return buf.decode("latin-1")


def password_ok(user, password):
    if MODE == "acceptall":
        return True
    return MODE == "vuln" and user == USER and password == PASSWORD


def run(cmd):
    """Tiny ash: `echo` with $((a+b)) / $((a*b)) arithmetic, nothing else."""
    cmd = cmd.strip()
    if not cmd:
        return b""
    if cmd.startswith("echo "):
        arg = cmd[5:]
        arg = ARITH.sub(
            lambda m: str(int(m.group(1)) + int(m.group(3)) if m.group(2) == "+"
                          else int(m.group(1)) * int(m.group(3))), arg)
        return arg.encode() + b"\r\n"
    return ("-sh: %s: not found\r\n" % cmd.split()[0]).encode()


def handle(conn):
    try:
        conn.sendall(NEGOTIATION)
        if SLOW_GREETING:
            time.sleep(1.5)
        conn.sendall(b"\r\n(none) login: ")
        while True:
            user = read_line(conn, echo=True)
            if user is None:
                return
            time.sleep(0.8)  # the radios answer slowly (NASL waits 3 s)
            conn.sendall(b"Password: ")
            password = read_line(conn, echo=False)
            if password is None:
                return
            time.sleep(1.0)
            if password_ok(user, password):
                break
            conn.sendall(b"\r\nLogin incorrect\r\n(none) login: ")
        conn.sendall(SHELL_BANNER + PROMPT)
        while True:
            line = read_line(conn, echo=True)
            if line is None or line.strip() == "exit":
                return
            if not NOEXEC:
                conn.sendall(run(line) + PROMPT)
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
