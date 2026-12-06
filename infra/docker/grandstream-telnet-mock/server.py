#!/usr/bin/env python3
"""Grandstream GXV camera Telnet mock — CVE-2013-3542.

GXV35xx / GXV36xx cameras and video servers expose a Telnet service where the
hardcoded account "!#/" (user name and password) opens the "Grandstream>"
management shell (help, quit, status, restart, restore, upgrade, tty_test).

GRANDSTREAM_MODE
  vuln       the "!#/" backdoor account logs in.
  patched    fixed firmware: every login (the backdoor too) is rejected.
  acceptall  a honeypot / broken login that accepts ANY password — not this
             vulnerability; the feed's random-password control must suppress
             the finding.

GRANDSTREAM_GREETING
  lower      greeting with a lowercase "grandstream" host name (default)
  model      greeting naming the model only ("Grandstream GXV3611_HD"), and a
             "username:" prompt in lowercase — the feed's case-insensitive
             gate must still test it.

GRANDSTREAM_NOHELP=1: the prompt comes back but `help` prints nothing — the
feed must fall back to the prompt evidence (QoD 75).

GRANDSTREAM_SLOW_GREETING=1: the "Username:" prompt is only sent ~1.5 s after
the connect, so it misses the scanner's first read.

GRANDSTREAM_SLOW_DEVICE=1: "Password:" comes ~1 s after the user name and the
`help` answer ~2 s after the command (busy embedded CPU).

GRANDSTREAM_ONE_CONNECTION=1: only the first Telnet session is served, every
later one is closed as soon as it sends its user name (rate limit / connection
lockout) — the feed's control login cannot run → QoD 75. A session counts once
the client sends its user-name line, so a bare connect/close probe (the test role's
`wait_for`) does not use up the slot. Restart the mock between scans.

GRANDSTREAM_SLOW_SHELL=<seconds>: the shell prompt only comes that long after
the password (slow accept-any login — the control must wait as long as the
backdoor login before calling the random password rejected).

Only `help`, `status` and `quit` do anything here; restart / restore / upgrade
answer that they are not available in the mock.
"""
import os
import socket
import threading
import time

MODE = os.environ.get("GRANDSTREAM_MODE", "patched")
GREETING = os.environ.get("GRANDSTREAM_GREETING", "lower")
NOHELP = os.environ.get("GRANDSTREAM_NOHELP", "0") == "1"
SLOW_GREETING = os.environ.get("GRANDSTREAM_SLOW_GREETING", "0") == "1"
SLOW_DEVICE = os.environ.get("GRANDSTREAM_SLOW_DEVICE", "0") == "1"
ONE_CONNECTION = os.environ.get("GRANDSTREAM_ONE_CONNECTION", "0") == "1"
SLOW_SHELL = float(os.environ.get("GRANDSTREAM_SLOW_SHELL", "0"))
SERVED = threading.Semaphore(1)
PORT = int(os.environ.get("TELNET_PORT", "23"))

BACKDOOR = "!#/"
PROMPT = b"Grandstream> "

if GREETING == "model":
    BANNER = b"\r\nGrandstream GXV3611_HD\r\n\r\nusername: "
    PW_PROMPT = b"password: "
else:
    BANNER = b"\r\ngrandstream\r\n\r\nUsername: "
    PW_PROMPT = b"Password: "

HELP = (
    b"==========================================\r\n"
    b"  help      : show this list\r\n"
    b"  quit      : exit telnet\r\n"
    b"  status    : show device status\r\n"
    b"  restart   : reboot the device\r\n"
    b"  restore   : reset settings to factory default\r\n"
    b"  upgrade   : upgrade firmware\r\n"
    b"  tty_test  : serial port test\r\n"
    b"==========================================\r\n"
)


def read_line(conn):
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        c = b[0]
        if c == 0x0A:
            break
        if c in (0x0D, 0x00):
            continue
        buf.append(c)
    return buf.decode("latin-1")


def login_ok(user, password):
    if MODE == "acceptall":
        return True
    return MODE == "vuln" and user == BACKDOOR and password == BACKDOOR


def answer(cmd):
    cmd = cmd.strip().lower()
    if not cmd:
        return b""
    if cmd == "help":
        return None if NOHELP else HELP
    if cmd == "status":
        return b"Model: GXV3611_HD\r\nFirmware: 1.0.3.29\r\n"
    if cmd in ("restart", "restore", "upgrade", "tty_test"):
        return b"not available\r\n"
    return b"Unknown command, type 'help'\r\n"


def handle(conn):
    claimed = False
    try:
        if SLOW_GREETING:
            time.sleep(1.5)
        conn.sendall(BANNER)
        while True:
            user = read_line(conn)
            if user is None:
                return
            # Single-session mode: the slot is taken by the first client that
            # actually logs in, not by a connect/close readiness probe.
            if ONE_CONNECTION and not claimed:
                if not SERVED.acquire(blocking=False):
                    return
                claimed = True
            if SLOW_DEVICE:
                time.sleep(1.0)
            conn.sendall(PW_PROMPT)
            password = read_line(conn)
            if password is None:
                return
            if login_ok(user.strip(), password.strip()):
                break
            time.sleep(0.3)
            conn.sendall(b"\r\nLogin incorrect\r\n" + BANNER.lstrip(b"\r\n").split(b"\r\n")[-1])
        if SLOW_SHELL:
            time.sleep(SLOW_SHELL)
        conn.sendall(b"\r\n" + PROMPT)
        while True:
            line = read_line(conn)
            if line is None:
                return
            if line.strip().lower() == "quit":
                return
            out = answer(line)
            if out is None:
                conn.sendall(PROMPT)
                continue
            if SLOW_DEVICE:
                time.sleep(2.0)
            conn.sendall(out + PROMPT)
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
