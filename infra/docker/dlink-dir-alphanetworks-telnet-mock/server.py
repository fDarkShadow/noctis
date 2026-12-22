#!/usr/bin/env python3
"""D-Link DIR-456U / DIR-600L / DIR-605L Telnet backdoor mock (CVE-2026-42373..42376).

DIR_PASSWORD  firmware password of the Alphanetworks account for the model
DIR_MODE      vuln (the account opens a BusyBox shell) | patched (it is rejected) |
              acceptall (any password opens a shell: not this vulnerability)
DIR_NOEXEC=1  banner and prompt, but command output never comes back (QoD 75)
"""
import os
import re
import socket
import threading
import time

MODE = os.environ.get("DIR_MODE", "patched")
SHELL = os.environ.get("DIR_SHELL", "msh")
NOEXEC = os.environ.get("DIR_NOEXEC", "0") == "1"
SLOW_GREETING = os.environ.get("DIR_SLOW_GREETING", "0") == "1"
PORT = int(os.environ.get("TELNET_PORT", "23"))
USER, PASSWORD = "Alphanetworks", os.environ.get("DIR_PASSWORD", "whdrv01_dlob_dir456U")

IAC, DO, WILL = 0xFF, 0xFD, 0xFB
# BusyBox telnetd negotiation: DO ECHO, DO NAWS, WILL ECHO, WILL SUPPRESS-GO-AHEAD.
NEGOTIATION = bytes([IAC, DO, 1, IAC, DO, 31, IAC, WILL, 1, IAC, WILL, 3])
SHELL_BANNER = (
    "\r\n\r\nBusyBox v1.14.1 (2017-01-20 14:35:27 CST) built-in shell (%s)\r\n"
    "Enter 'help' for a list of built-in commands.\r\n\r\n" % SHELL
).encode()
PROMPT = b"# "
ARITH = re.compile(r"\$\(\((\d+)\s*\+\s*(\d+)\)\)")
EXPR = re.compile(r"^expr\s+(\d+)\s*\+\s*(\d+)$")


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
    """Tiny shell: `echo` (with $((a+b)) only under ash) and `expr a + b`
    (only under msh); everything else is not found."""
    cmd = cmd.strip()
    if not cmd:
        return b""
    m = EXPR.match(cmd)
    if m and SHELL == "msh":
        return b"%d\r\n" % (int(m.group(1)) + int(m.group(2)))
    if cmd.startswith("echo "):
        arg = cmd[5:]
        if SHELL == "ash":
            arg = ARITH.sub(lambda m: str(int(m.group(1)) + int(m.group(2))), arg)
        return arg.encode() + b"\r\n"
    return ("%s: not found\r\n" % cmd.split()[0]).encode()


def handle(conn):
    try:
        conn.sendall(NEGOTIATION)
        if SLOW_GREETING:
            time.sleep(1.5)
        conn.sendall(b"\r\nLogin: ")
        while True:
            user = read_line(conn, echo=True)
            if user is None:
                return
            time.sleep(0.5)
            conn.sendall(b"Password: ")
            password = read_line(conn, echo=False)
            if password is None:
                return
            time.sleep(0.8)
            if password_ok(user, password):
                break
            conn.sendall(b"\r\nLogin incorrect\r\nLogin: ")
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
