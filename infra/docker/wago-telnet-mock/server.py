#!/usr/bin/env python3
"""WAGO I/O System 758 IPC Telnet console mock — CVE-2012-4879.

The 758-870/874/875/876 industrial PCs run Linux and expose their console over
Telnet (TCP/23): "WagoIPC1 login: ", "Password: ", then a "-sh" shell. The
factory accounts root:wago, admin:wago, user:user and guest:guest work, and
`su` takes the hard-coded super-user password "ko2003wa". A wrong login answers
"Login incorrect" after a short delay and asks again.

WAGO_MODE
  vuln       the factory accounts log in (default list above, or WAGO_ACCOUNTS).
  patched    every password was changed: all logins and `su` are rejected.
  acceptall  a honeypot / broken login that accepts ANY password — not this
             vulnerability; the feed's random-password control must suppress
             the finding.

WAGO_ACCOUNTS="user:user00,..."  replaces the account list (a pair that only
the older advisory names; a non-root login that then uses `su`).
WAGO_NOEVAL=1      the shell prompt comes back but commands print nothing —
                   the feed must fall back to the prompt evidence (QoD 75).
WAGO_SU_PASSWORD   super-user password for `su` (default ko2003wa; set it to
                   anything else for a device whose root password was changed).
WAGO_FAIL_DELAY    seconds before "Login incorrect" (default 3, like login(1)).
WAGO_SHELL_DELAY   seconds before the shell prompt after a login (slow login;
                   with acceptall, the control only sees the shell late).
WAGO_SLOW_GREETING=1  "login: " only ~1.5 s after the connect.
WAGO_SILENT_REJECT=1  a wrong password prints no "Login incorrect", only a new
                   "WagoIPC1 login: " prompt — the control must still count
                   as rejected (QoD 97).
WAGO_HOSTNAME      greeting host name (default WagoIPC1); "otherbox" gives a
                   plain Linux Telnet that the product gate must skip.
"""
import os
import re
import socket
import threading
import time

MODE = os.environ.get("WAGO_MODE", "patched")
NOEVAL = os.environ.get("WAGO_NOEVAL", "0") == "1"
SLOW_GREETING = os.environ.get("WAGO_SLOW_GREETING", "0") == "1"
HOSTNAME = os.environ.get("WAGO_HOSTNAME", "WagoIPC1")
SILENT_REJECT = os.environ.get("WAGO_SILENT_REJECT", "0") == "1"
PORT = int(os.environ.get("TELNET_PORT", "23"))
SU_PASSWORD = os.environ.get("WAGO_SU_PASSWORD", "ko2003wa")
# login(1) waits ~3 s before "Login incorrect" (LOGIN_FAIL_DELAY).
FAIL_DELAY = float(os.environ.get("WAGO_FAIL_DELAY", "3.0"))
# WAGO_SHELL_DELAY: seconds before the shell prompt after a login (slow PAM).
SHELL_DELAY = float(os.environ.get("WAGO_SHELL_DELAY", "0"))
UIDS = {"root": 0, "admin": 0, "user": 1000, "guest": 1001}

_acc = os.environ.get("WAGO_ACCOUNTS", "root:wago,admin:wago,user:user,guest:guest")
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
    return b"-sh-3.2# " if uid == 0 else b"-sh-3.2$ "


def run(cmd, uid):
    """The two read-only commands the feed sends; anything else: not found."""
    if NOEVAL:
        return b""
    m = re.fullmatch(r"echo NOCTIS\$\(\((\d+)\+(\d+)\)\)U\$\(id -u\)Z", cmd)
    if m:
        return ("NOCTIS%dU%dZ\r\n" % (int(m.group(1)) + int(m.group(2)), uid)).encode()
    m = re.fullmatch(r"echo NOCTISU\$\(id -u\)Z", cmd)
    if m:
        return ("NOCTISU%dZ\r\n" % uid).encode()
    name = cmd.split()[0] if cmd.split() else ""
    return ("-sh: %s: command not found\r\n" % name).encode() if name else b""


def handle(conn):
    try:
        conn.sendall(IAC_OPTS)
        if SLOW_GREETING:
            time.sleep(1.5)
        conn.sendall(b"\r\nLinux 2.6.20 (%s)\r\n\r\n%s login: " % (HOSTNAME.encode(), HOSTNAME.encode()))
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
            msg = b"" if SILENT_REJECT else b"Login incorrect\r\n"
            conn.sendall(msg + b"%s login: " % HOSTNAME.encode())
        uid = UIDS.get(user, 1002)
        if SHELL_DELAY:
            time.sleep(SHELL_DELAY)
        conn.sendall(prompt(uid))
        while True:
            line = read_line(conn)
            if line is None:
                return
            cmd = line.strip()
            if cmd == "su":
                conn.sendall(b"Password: ")
                pw = read_line(conn, echo=False)
                if pw is None:
                    return
                conn.sendall(b"\r\n")
                if (MODE == "vuln" and pw.strip() == SU_PASSWORD) or MODE == "acceptall":
                    uid = 0
                    conn.sendall(b"this is the super user account\r\n")
                else:
                    time.sleep(2.0)
                    conn.sendall(b"su: incorrect password\r\n")
            elif cmd:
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
