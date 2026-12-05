#!/usr/bin/env python3
"""ZyXEL PK5001Z / C1100Z modem Telnet console mock — CVE-2016-10401.

The CenturyLink / Qwest ZyXEL modems run BusyBox Linux and expose a Telnet
login (TCP/23): "PK5001Z login: ", "Password: ", then an ash shell ("$ ").
The backup account admin takes the ISP default password (CenturyL1nk,
CentryL1nk or QwestM0dem), and BusyBox `su` accepts the hard-coded root
password "zyad5001". A wrong login answers "Login incorrect" after a short
delay and asks again.

ZYXEL_MODE
  vuln       the backup account logs in (ZYXEL_ACCOUNTS, default
             admin:CenturyL1nk) and `su` takes zyad5001.
  patched    the passwords were changed: all logins and `su` are rejected.
  acceptall  a honeypot / broken login that accepts ANY password — not this
             vulnerability; the feed's random-password control must suppress
             the finding.

ZYXEL_ACCOUNTS="admin:QwestM0dem,..."  replaces the account list.
ZYXEL_BANNER=bcm     C1100Z greeting: "BCM963268 Broadband Router" + "Login: ".
ZYXEL_BANNER=other   a plain BusyBox Telnet ("OpenWrt login: ") that the
                     product gate must skip.
ZYXEL_NOEVAL=1       a CLI prompt ("> ") whose commands print nothing — the feed
                     must fall back to the prompt evidence (QoD 75).
ZYXEL_SU_PASSWORD    root password for `su` (default zyad5001; anything else
                     for a device whose root password was changed).
ZYXEL_ADMIN_UID      uid of the logged-in account (default 1000; 0 for a
                     firmware where admin is already root -> no `su`).
ZYXEL_NO_ID=1        BusyBox build without the `id` applet: the feed's
                     `$(id -u 2>/dev/null || whoami)` falls back to the user
                     name ("admin", "root" after su).
ZYXEL_FAIL_DELAY     seconds before "Login incorrect" (default 3, like login).
ZYXEL_SHELL_DELAY    seconds before the shell prompt after a login.
ZYXEL_SLOW_GREETING=1  the login prompt only ~1.5 s after the connect.
ZYXEL_SILENT_REJECT=1  a wrong password prints no "Login incorrect", only a
                     new login prompt — the control must still count as
                     rejected (QoD 97).
"""
import os
import re
import socket
import threading
import time

MODE = os.environ.get("ZYXEL_MODE", "patched")
NOEVAL = os.environ.get("ZYXEL_NOEVAL", "0") == "1"
SLOW_GREETING = os.environ.get("ZYXEL_SLOW_GREETING", "0") == "1"
BANNER = os.environ.get("ZYXEL_BANNER", "pk5001z")
SILENT_REJECT = os.environ.get("ZYXEL_SILENT_REJECT", "0") == "1"
PORT = int(os.environ.get("TELNET_PORT", "23"))
SU_PASSWORD = os.environ.get("ZYXEL_SU_PASSWORD", "zyad5001")
FAIL_DELAY = float(os.environ.get("ZYXEL_FAIL_DELAY", "3.0"))
SHELL_DELAY = float(os.environ.get("ZYXEL_SHELL_DELAY", "0"))
ADMIN_UID = int(os.environ.get("ZYXEL_ADMIN_UID", "1000"))
NO_ID = os.environ.get("ZYXEL_NO_ID", "0") == "1"
ID_CMD = r"\$\(id -u 2>/dev/null \|\| whoami\)"

_acc = os.environ.get("ZYXEL_ACCOUNTS", "admin:CenturyL1nk")
ACCOUNTS = dict(p.split(":", 1) for p in _acc.split(",") if ":" in p)

if BANNER == "bcm":
    GREETING = b"\r\nBCM963268 Broadband Router\r\n"
    LOGIN = b"Login: "
elif BANNER == "other":
    GREETING = b"\r\n\r\n"
    LOGIN = b"OpenWrt login: "
else:
    GREETING = b"\r\n\r\n"
    LOGIN = b"PK5001Z login: "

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
    if NOEVAL:
        return b"> "
    return b"# " if uid == 0 else b"$ "


def run(cmd, uid):
    """The two read-only commands the feed sends; anything else: not found."""
    if NOEVAL:
        return b""
    who = ("root" if uid == 0 else "admin") if NO_ID else str(uid)
    m = re.fullmatch(r"echo NOCTIS\$\(\((\d+)\+(\d+)\)\)U" + ID_CMD + "Z", cmd)
    if m:
        return ("NOCTIS%dU%sZ\r\n" % (int(m.group(1)) + int(m.group(2)), who)).encode()
    if re.fullmatch(r"echo NOCTISU" + ID_CMD + "Z", cmd):
        return ("NOCTISU%sZ\r\n" % who).encode()
    name = cmd.split()[0] if cmd.split() else ""
    return ("-sh: %s: not found\r\n" % name).encode() if name else b""


def handle(conn):
    try:
        conn.sendall(IAC_OPTS)
        if SLOW_GREETING:
            time.sleep(1.5)
        conn.sendall(GREETING + LOGIN)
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
            conn.sendall(msg + LOGIN)
        uid = ADMIN_UID
        if SHELL_DELAY:
            time.sleep(SHELL_DELAY)
        conn.sendall(b"\r\n\r\nBusyBox v1.17.2 built-in shell (ash)\r\n"
                     b"Enter 'help' for a list of built-in commands.\r\n\r\n")
        conn.sendall(prompt(uid))
        while True:
            line = read_line(conn)
            if line is None:
                return
            cmd = line.strip()
            if cmd == "su" and not NOEVAL:
                conn.sendall(b"Password: ")
                pw = read_line(conn, echo=False)
                if pw is None:
                    return
                conn.sendall(b"\r\n")
                if (MODE == "vuln" and pw.strip() == SU_PASSWORD) or MODE == "acceptall":
                    uid = 0
                else:
                    time.sleep(3.0)  # BusyBox su failure delay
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
