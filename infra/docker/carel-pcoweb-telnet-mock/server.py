#!/usr/bin/env python3
"""CAREL pCOWeb Telnet console mock — CVE-2019-13553.

The pCOWeb HVAC network card runs Linux and exposes its console over Telnet
(TCP/23): "pCOWeb login: ", "Password: ", then the "Executing profile" banner
and a bash prompt "[root@pCOWeb root]# ". The root account keeps its factory
password ("froot", or "frootSX4jfH" on some builds). A wrong login answers
"Login incorrect" after a short delay and asks again.

PCOWEB_MODE
  vuln       root logs in with PCOWEB_PASSWORD (default "froot").
  patched    the root password was changed: every login is rejected.
  acceptall  a honeypot / broken login that accepts ANY password — not this
             vulnerability; the feed's random-password control must suppress
             the finding.

PCOWEB_PASSWORD     root password in vuln mode (default froot; frootSX4jfH
                    exercises the second password of the feed).
PCOWEB_NOEVAL=1     the prompt comes back but commands print nothing — the feed
                    must fall back to the prompt evidence (QoD 75).
PCOWEB_FAIL_DELAY   seconds before "Login incorrect" (default 3, like login(1)).
PCOWEB_SHELL_DELAY  seconds before the banner/prompt after a login.
PCOWEB_SLOW_GREETING=1  "login: " only ~1.5 s after the connect.
PCOWEB_HOSTNAME     greeting host name (default pCOWeb); "otherbox" gives a
                    plain Linux Telnet that the product gate must skip.
PCOWEB_WAIT_NEGOTIATION=1  asks DO TERMINAL-TYPE and only prints the login
                    prompt once the client answered an option (netkit-style
                    telnetd that blocks on negotiation).
PCOWEB_PROMPT       shell prompt override (e.g. "sh-2.05# " for a renamed
                    prompt with no product marker).
"""
import os
import re
import socket
import threading
import time

MODE = os.environ.get("PCOWEB_MODE", "patched")
PASSWORD = os.environ.get("PCOWEB_PASSWORD", "froot")
NOEVAL = os.environ.get("PCOWEB_NOEVAL", "0") == "1"
SLOW_GREETING = os.environ.get("PCOWEB_SLOW_GREETING", "0") == "1"
HOSTNAME = os.environ.get("PCOWEB_HOSTNAME", "pCOWeb")
PORT = int(os.environ.get("TELNET_PORT", "23"))
FAIL_DELAY = float(os.environ.get("PCOWEB_FAIL_DELAY", "3.0"))
SHELL_DELAY = float(os.environ.get("PCOWEB_SHELL_DELAY", "0"))
PROMPT_OVERRIDE = os.environ.get("PCOWEB_PROMPT", "")
WAIT_NEGOTIATION = os.environ.get("PCOWEB_WAIT_NEGOTIATION", "0") == "1"
UIDS = {"root": 0}

# IAC WILL ECHO, IAC WILL SGA, IAC DO NAWS — like the device's telnetd.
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
    return MODE == "vuln" and user == "root" and password == PASSWORD


def prompt(user):
    if PROMPT_OVERRIDE:
        return PROMPT_OVERRIDE.encode()
    return ("[%s@%s %s]%s " % (user, HOSTNAME, user if user == "root" else "~",
                               "#" if UIDS.get(user, 500) == 0 else "$")).encode()


def run(cmd, uid):
    """The read-only command the feed sends; anything else: not found."""
    if NOEVAL:
        return b""
    m = re.fullmatch(r"echo NOCTIS\$\(\((\d+)\+(\d+)\)\)U\$\(id -u\)Z", cmd)
    if m:
        return ("NOCTIS%dU%dZ\r\n" % (int(m.group(1)) + int(m.group(2)), uid)).encode()
    name = cmd.split()[0] if cmd.split() else ""
    return ("bash: %s: command not found\r\n" % name).encode() if name else b""


def handle(conn):
    try:
        conn.sendall(IAC_OPTS)
        if WAIT_NEGOTIATION:
            # IAC DO TERMINAL-TYPE, then block until the client sends an
            # IAC WILL/WONT reply (3 bytes starting with 0xFF).
            conn.sendall(bytes([255, 253, 24]))
            while True:
                b = conn.recv(1)
                if not b:
                    return
                if b[0] == 0xFF:
                    conn.recv(2)
                    break
        if SLOW_GREETING:
            time.sleep(1.5)
        conn.sendall(b"\r\n%s login: " % HOSTNAME.encode())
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
            conn.sendall(b"Login incorrect\r\n\r\n%s login: " % HOSTNAME.encode())
        uid = UIDS.get(user, 500)
        if SHELL_DELAY:
            time.sleep(SHELL_DELAY)
        if not PROMPT_OVERRIDE:
            conn.sendall(b"Executing profile..... /usr/local/root/flash/bin:/bin:/sbin:/usr/bin\r\n")
        conn.sendall(prompt(user))
        while True:
            line = read_line(conn)
            if line is None:
                return
            cmd = line.strip()
            if cmd:
                conn.sendall(run(cmd, uid))
            conn.sendall(prompt(user))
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
