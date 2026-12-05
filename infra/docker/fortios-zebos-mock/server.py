#!/usr/bin/env python3
"""FortiOS 5.2.3 — ZebOS routing shell without authentication (CVE-2015-7361).

With HA and the HA dedicated management interface enabled, FortiOS 5.2.3
leaves the internal ZebOS routing shell (IP Infusion's Zebra-derived vty CLI)
on TCP 2650 open without a password. Like a Zebra/Quagga vty, the shell
negotiates Telnet options (WILL ECHO, WILL SGA, DO NAWS), echoes what is
typed, prints a greeting and a "<host>> " prompt, and answers "show version"
with the ZebOS version block.

ZEBOS_MODE
  vuln          open shell, greeting + prompt; "show version" prints
                "ZebOS version … / Copyright … IP Infusion Inc.".
  slow          same shell, but nothing is sent on connect and every answer
                comes ~1.5 s after the command (missed by the first read).
  patched       vty with a password: "User Access Verification / Password:",
                every attempt refused, nothing typed is run.
  patched_slow  same password vty, but the greeting (which names the ZebOS
                version and IP Infusion) only comes after the first input, so
                it lands in the reply to the command (must stay clean).
  echo          not this bug: a reflector that echoes each line back after a
                "> " prompt (must stay clean — the markers are never sent).
"""
import os
import socket
import threading
import time

MODE = os.environ.get("ZEBOS_MODE", "patched")
PORT = int(os.environ.get("ZEBOS_PORT", "2650"))
HOST = "FGT-HA"

IAC, WILL, DO, DONT, SB, SE = 0xFF, 0xFB, 0xFD, 0xFE, 0xFA, 0xF0
# WILL ECHO, WILL SGA, DO NAWS, DONT LINEMODE (as a Zebra vty sends them)
NEGOTIATION = bytes([IAC, WILL, 1, IAC, WILL, 3, IAC, DO, 31, IAC, DONT, 34])

GREETING = (b"\r\nHello, this is ZebOS (version 7.10.6).\r\n"
            b"Copyright 2001-2014, IP Infusion Inc.\r\n\r\n")
PW_GREETING = (b"\r\nHello, this is ZebOS version 7.10.6.\r\n"
               b"Copyright (C) 2001-2014 IP Infusion Inc.\r\n\r\n"
               b"User Access Verification\r\n\r\n")
VERSION = (b"ZebOS version 7.10.6 IPIRouter 05/12/2015 13:41:07\r\n"
           b" Copyright (C) 2001-2014 IP Infusion Inc.\r\n")


def read_line(conn, echo):
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        c = b[0]
        if c == IAC:
            cmd = conn.recv(1)
            if not cmd:
                return None
            if cmd[0] == SB:  # skip a subnegotiation up to IAC SE
                prev = 0
                while True:
                    x = conn.recv(1)
                    if not x:
                        return None
                    if prev == IAC and x[0] == SE:
                        break
                    prev = x[0]
            elif cmd[0] in (WILL, 0xFC, DO, DONT):
                conn.recv(1)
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


def run(line):
    cmd = " ".join(line.split()).lower()
    if not cmd:
        return b""
    if cmd in ("show version", "sh ver", "show ver"):
        return VERSION
    return b"% Unknown command.\r\n"


def shell(conn):
    slow = MODE == "slow"
    conn.sendall(NEGOTIATION)
    prompt = ("%s> " % HOST).encode()
    if not slow:
        conn.sendall(GREETING + prompt)
    while True:
        line = read_line(conn, echo=not slow)
        if line is None:
            return
        if line.strip() in ("exit", "quit", "logout"):
            return
        out = run(line)
        if slow:
            time.sleep(1.5)
        conn.sendall(out + prompt)


def password_vty(conn):
    late = MODE == "patched_slow"
    conn.sendall(NEGOTIATION)
    if not late:
        conn.sendall(PW_GREETING + b"Password: ")
    for _ in range(3):
        if read_line(conn, echo=False) is None:
            return
        if late:
            conn.sendall(PW_GREETING + b"Password: ")
            late = False
            continue
        time.sleep(0.3)
        conn.sendall(b"\r\nPassword: ")
    conn.sendall(b"% Bad passwords, too many failures!\r\n")


def echo(conn):
    conn.sendall(b"\r\n> ")
    while True:
        line = read_line(conn, echo=False)
        if line is None:
            return
        conn.sendall(line.encode("latin-1") + b"\r\n> ")


def handle(conn):
    try:
        if MODE in ("vuln", "slow"):
            shell(conn)
        elif MODE == "echo":
            echo(conn)
        else:
            password_vty(conn)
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
