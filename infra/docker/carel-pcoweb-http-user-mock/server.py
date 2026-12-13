#!/usr/bin/env python3
"""CAREL pCOWeb Telnet console mock — account 'http' without a password.

The pCOWeb HVAC network card runs Linux and exposes its console over Telnet (TCP/23): "pCOWeb login: ",
then, for most accounts, "Password: ". On vulnerable firmware the account 'http' has an empty
password and the console goes straight to the "Executing profile" banner and a bash prompt
"[http@pCOWeb ~]$ " without asking for one. Every other account is asked for a password (all
passwords are refused here).

PCOWEB_MODE
  vuln       'http' logs in without a password.
  patched    the account has a password: 'http' is asked for one and refused like anyone else.
  acceptall  a honeypot / broken console that drops ANY account straight into the shell (the feed's
             random-account control must suppress the finding).
  PCOWEB_NOEVAL=1 (with vuln): the prompt comes back but commands print nothing -> QoD 75.
  echo       not this bug: a reflector that names the product and sends back every line.
"""
import os
import re
import socket
import threading
import time

MODE = os.environ.get("PCOWEB_MODE", "patched")
NOEVAL = os.environ.get("PCOWEB_NOEVAL", "0") == "1"
SLOW_GREETING = False
HOSTNAME = "pCOWeb"
PORT = int(os.environ.get("TELNET_PORT", "23"))
FAIL_DELAY = float(os.environ.get("PCOWEB_FAIL_DELAY", "1.0"))
SHELL_DELAY = float(os.environ.get("PCOWEB_SHELL_DELAY", "0"))
PROMPT_OVERRIDE = ""
WAIT_NEGOTIATION = False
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


def no_password(user):
    """True when the console skips the password prompt for this account."""
    return MODE == "acceptall" or (MODE == "vuln" and user == "http")


def prompt(user):
    if PROMPT_OVERRIDE:
        return PROMPT_OVERRIDE.encode()
    return ("[%s@%s %s]%s " % (user, HOSTNAME, user if user == "root" else "~",
                               "#" if UIDS.get(user, 500) == 0 else "$")).encode()


def run(cmd, uid):
    """The read-only command the feed sends; anything else: not found."""
    if NOEVAL:
        return b""
    m = re.fullmatch(r"echo (NOCTIS[0-9a-f]+)\$\(\((\d+)\+(\d+)\)\)", cmd)
    if m:
        return ("%s%d\r\n" % (m.group(1), int(m.group(2)) + int(m.group(3)))).encode()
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
        if MODE == "echo":
            while True:
                line = read_line(conn, echo=False)
                if line is None:
                    return
                conn.sendall(line.encode("latin-1") + b"\r\npCOWeb login: ")
        while True:
            user = read_line(conn)
            if user is None:
                return
            user = user.strip()
            if no_password(user):
                break
            conn.sendall(b"Password: ")
            password = read_line(conn, echo=False)
            if password is None:
                return
            conn.sendall(b"\r\n")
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
