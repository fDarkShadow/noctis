#!/usr/bin/env python3
"""Sollae Systems (ezTCP) Telnet management console mock — CVE-2018-12924.

Serial-Ethernet-Modules (CSE/CIE/EZL…) and Remote-I/O-Device-Servers (CIE-H1x)
run a Telnet console on 23: greeting "<model> Management Console … Sollae
Systems", then "password:" (or the "lsh>" prompt straight away when no
password is set). MIC-family units greet with "MIC" + "Copyright(c) Sollae
Systems Co.,Ltd." and use the "msh>" prompt. `st net` prints the socket table
("proto name local address peer address sendq state").

SOLLAE_MODE
  vuln       password prompt; the factory password "sollae" opens "lsh>",
             any other password re-prompts.
  mic        same as vuln with the MIC greeting and the "msh>" prompt.
  nopw       no password configured: the greeting ends on "lsh>".
  patched    password prompt; the password was changed, so "sollae" is
             rejected like any other.
  acceptall  a honeypot / broken console that opens "lsh>" for ANY password —
             not this vulnerability; the feed's random-password control must
             suppress the finding.

SOLLAE_NOEXEC=1: the shell prompt appears but commands print nothing (only a
new prompt) — the feed must fall back to the prompt-only evidence (QoD 75).
SOLLAE_SLOW_GREETING=1: the greeting is sent ~1.5 s after the connection.
"""
import os
import socket
import threading
import time

MODE = os.environ.get("SOLLAE_MODE", "patched")
NOEXEC = os.environ.get("SOLLAE_NOEXEC", "0") == "1"
SLOW_GREETING = os.environ.get("SOLLAE_SLOW_GREETING", "0") == "1"
PORT = int(os.environ.get("TELNET_PORT", "23"))
PASSWORD = "sollae"

IAC = 0xFF

if MODE == "mic":
    GREETING = (b"\r\nMIC Management Console v1.2A\r\n"
                b"Copyright(c) Sollae Systems Co.,Ltd.\r\n")
    PROMPT = b"msh>"
else:
    GREETING = b"\r\nCSE-M53N Management Console v2.4C Sollae Systems\r\n"
    PROMPT = b"lsh>"

ST_NET = (
    b"proto name    local address      peer address       sendq  state\r\n"
    b"----- ------- ------------------ ------------------ ------ -----------\r\n"
    b"TCP   tty     10.1.0.1(1470)     0.0.0.0(0)         0      LISTEN\r\n"
    b"TCP   telnet  10.1.0.1(23)       10.1.0.254(40122)  0      ESTABLISHED\r\n"
)


def read_line(conn, echo):
    """Read one line, dropping IAC sequences; echo typed bytes when asked."""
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


def password_ok(password):
    if MODE == "acceptall":
        return True
    return MODE in ("vuln", "mic") and password == PASSWORD


def run(cmd):
    cmd = cmd.strip()
    if not cmd or NOEXEC:
        return b""
    if cmd == "st net":
        return ST_NET
    if cmd in ("exit", "quit"):
        return b""
    return b"Unknown command\r\n"


def handle(conn):
    try:
        if SLOW_GREETING:
            time.sleep(1.5)
        conn.sendall(GREETING)
        if MODE != "nopw":
            while True:
                conn.sendall(b"password:")
                password = read_line(conn, echo=False)
                if password is None:
                    return
                time.sleep(0.3)
                if password_ok(password):
                    conn.sendall(b"\r\n")
                    break
                conn.sendall(b"\r\nwrong password\r\n")
        conn.sendall(PROMPT)
        while True:
            line = read_line(conn, echo=True)
            if line is None or line.strip() in ("exit", "quit"):
                return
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
