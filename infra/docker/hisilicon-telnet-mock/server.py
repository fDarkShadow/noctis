#!/usr/bin/env python3
"""HiSilicon-based video encoder Telnet console mock — CVE-2020-24218.

URayTech-family IPTV/H.264/H.265 encoders (HiSilicon SoC, HiLinux) run a
BusyBox telnetd on TCP/23: "(none) login: ", "Password: ", then a
"Welcome to HiLinux." banner and a root shell. root logs in with a password
hard-coded in the firmware ("neworange88888888" or "newsheen"). A wrong login
answers "Login incorrect" after a short delay and asks again.

HISI_MODE
  vuln       the hard-coded root passwords log in (or HISI_ACCOUNTS).
  patched    every login is rejected.
  acceptall  a honeypot / broken login accepting ANY password — the feed's
             random-password control must suppress the finding.

HISI_ACCOUNTS="root:newsheen"  replaces the account list.
HISI_NOEVAL=1      the shell prompt comes back but commands print nothing —
                   the feed falls back to the welcome banner (QoD 75).
HISI_FAIL_DELAY    seconds before "Login incorrect" (default 3).
HISI_SHELL_DELAY   seconds before the banner after a login (slow login).
HISI_SLOW_GREETING=1  "login: " only ~1.5 s after the connect.
HISI_HOSTNAME      greeting host name (default "(none)"); "otherbox" gives a
                   plain BusyBox Telnet that the product gate must skip.
"""
import os
import re
import socket
import threading
import time

MODE = os.environ.get("HISI_MODE", "patched")
NOEVAL = os.environ.get("HISI_NOEVAL", "0") == "1"
SLOW_GREETING = os.environ.get("HISI_SLOW_GREETING", "0") == "1"
HOSTNAME = os.environ.get("HISI_HOSTNAME", "(none)")
PORT = int(os.environ.get("TELNET_PORT", "23"))
FAIL_DELAY = float(os.environ.get("HISI_FAIL_DELAY", "3.0"))
SHELL_DELAY = float(os.environ.get("HISI_SHELL_DELAY", "0"))

_acc = os.environ.get("HISI_ACCOUNTS", "root:neworange88888888,root:newsheen")
ACCOUNTS = [tuple(p.split(":", 1)) for p in _acc.split(",") if ":" in p]

# IAC WILL ECHO, IAC WILL SGA, IAC DO NAWS — like busybox telnetd.
IAC_OPTS = bytes([255, 251, 1, 255, 251, 3, 255, 253, 31])


def read_line(conn, echo=True):
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        c = b[0]
        if c == 0xFF:  # skip IAC sequences sent by a client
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


def login_ok(user, password):
    if MODE == "acceptall":
        return True
    return MODE == "vuln" and (user, password) in ACCOUNTS


def prompt(uid):
    return b"# " if uid == 0 else b"$ "


def run(cmd, uid):
    """The read-only command the feed sends; anything else: not found."""
    if NOEVAL:
        return b""
    m = re.fullmatch(r"echo NOCTIS\$\(\((\d+)\+(\d+)\)\)U\$\(id -u\)Z", cmd)
    if m:
        return ("NOCTIS%dU%dZ\r\n" % (int(m.group(1)) + int(m.group(2)), uid)).encode()
    name = cmd.split()[0] if cmd.split() else ""
    return ("-sh: %s: not found\r\n" % name).encode() if name else b""


def handle(conn):
    try:
        conn.sendall(IAC_OPTS)
        if SLOW_GREETING:
            time.sleep(1.5)
        conn.sendall(b"\r\n\r\n%s login: " % HOSTNAME.encode())
        while True:
            user = read_line(conn)
            if user is None:
                return
            conn.sendall(b"Password: ")
            password = read_line(conn, echo=False)
            if password is None:
                return
            conn.sendall(b"\r\n")
            user = user.strip()
            if login_ok(user, password.strip()):
                break
            time.sleep(FAIL_DELAY)
            conn.sendall(b"Login incorrect\r\n%s login: " % HOSTNAME.encode())
        uid = 0
        if SHELL_DELAY:
            time.sleep(SHELL_DELAY)
        conn.sendall(b"\r\nWelcome to HiLinux.\r\n" + prompt(uid))
        while True:
            line = read_line(conn)
            if line is None:
                return
            cmd = line.strip()
            if cmd:
                conn.sendall(run(cmd, uid))
            conn.sendall(prompt(uid))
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
