#!/usr/bin/env python3
"""IZON IP camera Telnet console mock — CVE-2013-6236.

The Stem Innovation IZON camera (firmware 2.0.2) runs a BusyBox Linux with
telnetd on TCP/23: "izon login: ", "Password: ", then an ash shell. Three
hard-coded accounts log in and cannot be changed by the owner:
root:stemroot, admin:/ADMIN/ and mg3500:merlin. A wrong login answers
"Login incorrect" after a short delay and asks again.

IZON_MODE
  vuln       the hard-coded accounts log in (list above, or IZON_ACCOUNTS).
  patched    the hard-coded passwords are gone: every login is rejected.
  acceptall  a honeypot / broken login that accepts ANY password — not this
             vulnerability; the feed's random-password control must suppress
             the finding.

IZON_ACCOUNTS="mg3500:merlin,..."  replaces the account list.
IZON_NOEVAL=1      the shell prompt comes back but commands print nothing —
                   the feed must fall back to the prompt evidence (QoD 75).
IZON_FAIL_DELAY    seconds before "Login incorrect" (default 3, like login(1)).
IZON_SHELL_DELAY   seconds before the shell prompt after a login (slow login;
                   with acceptall, the control only sees the shell late).
IZON_SLOW_GREETING=1  "login: " only ~1.5 s after the connect.
IZON_HOSTNAME      greeting host name (default izon); "otherbox" gives a plain
                   BusyBox Telnet that the product gate must skip.
"""
import os
import re
import socket
import threading
import time

MODE = os.environ.get("IZON_MODE", "patched")
NOEVAL = os.environ.get("IZON_NOEVAL", "0") == "1"
SLOW_GREETING = os.environ.get("IZON_SLOW_GREETING", "0") == "1"
HOSTNAME = os.environ.get("IZON_HOSTNAME", "izon")
PORT = int(os.environ.get("TELNET_PORT", "23"))
FAIL_DELAY = float(os.environ.get("IZON_FAIL_DELAY", "3.0"))
SHELL_DELAY = float(os.environ.get("IZON_SHELL_DELAY", "0"))
UIDS = {"root": 0, "admin": 0, "mg3500": 500}

_acc = os.environ.get("IZON_ACCOUNTS", "root:stemroot,admin:/ADMIN/,mg3500:merlin")
ACCOUNTS = dict(p.split(":", 1) for p in _acc.split(",") if ":" in p)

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
    return MODE == "vuln" and ACCOUNTS.get(user) == password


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
        uid = UIDS.get(user, 1000)
        if SHELL_DELAY:
            time.sleep(SHELL_DELAY)
        conn.sendall(b"\r\n\r\nBusyBox v1.12.1 built-in shell (ash)\r\n"
                     b"Enter 'help' for a list of built-in commands.\r\n\r\n" + prompt(uid))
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
