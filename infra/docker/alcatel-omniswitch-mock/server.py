#!/usr/bin/env python3
"""Alcatel OmniSwitch 7700/7800 AOS 5.1.1 — Telnet backdoor on TCP 6778 (CVE-2002-1272).

AOS 5.1.1 left a development Telnet server on TCP 6778 that drops straight into
the VxWorks target shell ("-> " prompt) without any login. The shell is a C
interpreter: a typed expression is evaluated and printed as
"value = <decimal> = 0x<hex>" (plus " = '<c>'" when the value is a printable
byte), like the real VxWorks 5.x shell.

OMNISWITCH_MODE
  vuln     backdoor shell, no login: "a*b" -> "value = <a*b> = 0x<hex>".
  slow     same shell, but nothing is sent on connect and every answer comes
           ~1.5 s after the command (output missed by the first 500 ms read).
  patched  a VxWorks shell with shellLogin enabled: "login:" / "Password:",
           every attempt refused, nothing typed is evaluated. (AOS 5.1.1.R02+
           simply drops the 6778 service; a closed port needs no mock.)
  echo     not this bug: a reflector that echoes each line back followed by a
           "-> " prompt (must stay clean — the product is never echoed).
"""
import os
import re
import socket
import threading
import time

MODE = os.environ.get("OMNISWITCH_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "6778"))

IAC, WILL = 0xFF, 0xFB
NEGOTIATION = bytes([IAC, WILL, 1, IAC, WILL, 3])  # WILL ECHO, WILL SGA
EXPR = re.compile(r"^\s*(-?\d+)\s*([-+*/])\s*(-?\d+)\s*;?\s*$")


def read_line(conn, echo):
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


def evaluate(line):
    m = EXPR.match(line)
    if not m:
        return b"undefined symbol: " + line.strip().encode("latin-1", "replace") + b"\r\n"
    a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
    if op == "/" and b == 0:
        return b"divide by zero\r\n"
    v = {"+": a + b, "-": a - b, "*": a * b, "/": int(a / b) if b else 0}[op]
    v &= 0xFFFFFFFF  # 32-bit int, as on the PowerPC target
    sv = v - (1 << 32) if v & 0x80000000 else v
    out = "value = %d = 0x%x" % (sv, v)
    if 0x20 <= v < 0x7F:
        out += " = '%s'" % chr(v)
    return (out + "\r\n").encode()


def shell(conn):
    slow = MODE == "slow"
    conn.sendall(NEGOTIATION)
    if not slow:
        conn.sendall(b"\r\n-> ")
    while True:
        line = read_line(conn, echo=not slow)
        if line is None:
            return
        if line.strip() in ("logout", "exit"):
            return
        out = evaluate(line) if line.strip() else b""
        if slow:
            time.sleep(1.5)
        conn.sendall(out + b"-> ")


def login(conn):
    conn.sendall(NEGOTIATION)
    while True:
        conn.sendall(b"\r\nlogin: ")
        if read_line(conn, echo=True) is None:
            return
        conn.sendall(b"Password: ")
        if read_line(conn, echo=False) is None:
            return
        time.sleep(0.3)
        conn.sendall(b"\r\nLogin incorrect\r\n")


def echo(conn):
    conn.sendall(b"\r\n-> ")
    while True:
        line = read_line(conn, echo=False)
        if line is None:
            return
        conn.sendall(line.encode("latin-1") + b"\r\n-> ")


def handle(conn):
    try:
        if MODE in ("vuln", "slow"):
            shell(conn)
        elif MODE == "echo":
            echo(conn)
        else:
            login(conn)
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
