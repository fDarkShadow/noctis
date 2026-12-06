#!/usr/bin/env python3
"""ACC Tigris remote access server — "Login:" prompt runs commands (CVE-1999-0383).

The Tigris login line editor prints "Login:" and pre-loads the hidden text
"login " in its input buffer; on Enter the whole buffer goes to the command
interpreter ("login <name>"). Up to OS 10.5.8, Ctrl-U (delete to beginning of
line) also wipes the hidden "login " prefix, so "^U SHOW <Enter>" runs the SHOW
command without logging in and prints the running configuration (written as
the SET / ADD commands that rebuild it, paged with "Type 'Q' to quit").
Fixed in 11.1.23.3 (ACC PSR 11010): the prefix can no longer be erased.

The configuration below is illustrative (same command syntax as the ACC
workaround posted to Bugtraq: "ADD ACCESS ENTRY …", "SET SR PORT STATE …").

TIGRIS_MODE
  vuln     ^U wipes the prefix: "SHOW" prints the configuration (2 pages).
  slow     same, but the configuration comes ~1.5 s after Enter.
  patched  fixed release: ^U only clears what the user typed, so the line is
           still "login SHOW" -> "Password:" then "Login incorrect".
  motd     not this bug: patched login whose banner holds upper-case "SET …" /
           "ADD …" lines, printed again before Password: and after each failed
           login (must stay clean — banner lines are not configuration).
  echo     not this bug: a reflector with a "Login:" prompt that sends each
           line back (must stay clean).
"""
import os
import socket
import threading
import time

MODE = os.environ.get("TIGRIS_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))

IAC, WILL, DO = 0xFF, 0xFB, 0xFD
NEGOTIATION = bytes([IAC, WILL, 1, IAC, WILL, 3, IAC, DO, 24])  # WILL ECHO, WILL SGA, DO TTYPE
PREFIX = "login "

MOTD = (
    "\r\nSET UP BY NETOPS - CALL X1234\r\n"
    "ADD NEW USERS VIA THE HELPDESK\r\n"
)

PAGE1 = (
    "SET SYSTEM NAME tigris-pop1\r\n"
    "SET IP ADDRESS ETHERNET 1 10.20.0.1 255.255.255.0\r\n"
    "ADD IP ROUTE 0.0.0.0 0.0.0.0 10.20.0.254 1\r\n"
    "ADD RADIUS SERVER 10.20.0.5 AUTHENTICATION\r\n"
    "SET RADIUS SECRET ********\r\n"
    "ADD DIALIN NUMBER 5550100\r\n"
    "-- Type 'Q' to quit, any other key to continue --"
)
PAGE2 = (
    "\r\nADD ACCESS ENTRY 10.20.0.0 255.255.0.0 23 TELNET\r\n"
    "SET SR PORT STATE 1 ENABLED\r\n"
    "RESET\r\n"
)


def read_line(conn, echo, buf_init=""):
    """Line editor: ^U erases the buffer (prefix included when buf_init is
    erasable), Enter returns it. Returns (line, erased_prefix)."""
    buf = list(buf_init)
    keep = 0 if MODE in ("vuln", "slow") else len(buf_init)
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
            return "".join(buf)
        if c == 0x15:  # ^U
            del buf[keep:]
            continue
        if c in (0x08, 0x7F):
            if len(buf) > keep:
                buf.pop()
            continue
        if c == 0x00:
            continue
        buf.append(chr(c))
        if echo:
            conn.sendall(bytes([c]))


def tigris(conn):
    motd = MOTD.encode() if MODE == "motd" else b""
    conn.sendall(NEGOTIATION + b"\r\nACC Tigris\r\n" + motd + b"\r\nLogin: ")
    while True:
        line = read_line(conn, echo=True, buf_init=PREFIX)
        if line is None:
            return
        cmd = line.strip().upper()
        if cmd.startswith("LOGIN"):
            conn.sendall(motd + b"Password: ")
            if read_line(conn, echo=False) is None:
                return
            time.sleep(0.3)
            conn.sendall(b"\r\nLogin incorrect\r\n" + motd + b"\r\nLogin: ")
            continue
        if cmd == "SHOW":
            if MODE == "slow":
                time.sleep(1.5)
            conn.sendall(PAGE1.encode())
            k = conn.recv(1)
            if not k:
                return
            if k.upper() != b"Q":
                conn.sendall(PAGE2.encode())
            conn.sendall(b"\r\nLogin: ")
            continue
        conn.sendall(b"Invalid command\r\n\r\nLogin: ")


def echo(conn):
    conn.sendall(b"\r\nLogin: ")
    while True:
        line = read_line(conn, echo=False)
        if line is None:
            return
        conn.sendall(line.encode("latin-1") + b"\r\nLogin: ")


def handle(conn):
    try:
        if MODE == "echo":
            echo(conn)
        else:
            tigris(conn)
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
