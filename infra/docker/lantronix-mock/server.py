#!/usr/bin/env python3
"""Lantronix device server Telnet console mock — CVE-2018-12925.

Lantronix MSS / ETS / LRS / SCS device servers run a Telnet console that greets
with the firmware version and "Type HELP at the 'Local_N> ' prompt for
assistance.", then asks "Username>". The username is only an identifier: with
the login password disabled (factory default) any name opens the "Local_N>"
command prompt. SHOW SERVER prints the server table ("Hardware Addr:",
"Name/Nodenum:", "Ident String:"…). With "Incoming Password" protection on, the
console prints "#" and waits for the (non-echoed) login password first.

LANTRONIX_MODE
  vuln       greeting + "Username>"; any username opens "Local_2>".
  plainprompt  same, but the prompt is configured as plain "Local>" (the MSS
             manual's default) — the NASL's "Local_.+>" misses it.
  renamed    same, but the prompt was renamed to "MSS_1>" — only the SHOW
             SERVER output proves access.
  patched    login password set: "#" prompt; nothing but the right password
             gets in (the feed never sends one).
  userpw     greeting + "Username>", then "Password>" — a per-user password
             (not this vulnerability); no "Local_" prompt follows a username.

LANTRONIX_NOEXEC=1: the prompt appears but commands print nothing (only a new
prompt) — the feed must fall back to the prompt-only evidence (QoD 75).
LANTRONIX_SLOW_GREETING=1: the greeting is sent ~1.5 s after the connection.
"""
import os
import socket
import threading
import time

MODE = os.environ.get("LANTRONIX_MODE", "patched")
NOEXEC = os.environ.get("LANTRONIX_NOEXEC", "0") == "1"
SLOW_GREETING = os.environ.get("LANTRONIX_SLOW_GREETING", "0") == "1"
PORT = int(os.environ.get("TELNET_PORT", "23"))

IAC = 0xFF
PROMPT = {"plainprompt": b"Local> ", "renamed": b"MSS_1> "}.get(MODE, b"Local_2> ")

GREETING = (
    b"\r\n\r\nLantronix ETS32PR Version V3.6/8(010807)\r\n\r\n"
    b"Type HELP at the '" + PROMPT + b"' prompt for assistance.\r\n\r\n"
)

SHOW_SERVER = (
    b"ETS32PR Version V3.6/8(010807)         Uptime:           67 Days  23:09\r\n"
    b"Hardware Addr: 00-80-a3-24-00-1a       Name/Nodenum:      ETS_24001A/ 0\r\n"
    b"Ident String: Terminal Server\r\n\r\n"
    b"Incoming Logins:  Telnet   Rlogin   (No Passwords Required)\r\n"
    b"Prompt:                Local_%n%P>\r\n"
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


def run(cmd):
    cmd = cmd.strip().upper()
    if not cmd or NOEXEC:
        return b""
    if cmd in ("SHOW SERVER", "SHO SERV", "SH SE"):
        return SHOW_SERVER
    return b"%Error: Unknown command\r\n"


def handle(conn):
    try:
        if SLOW_GREETING:
            time.sleep(1.5)
        if MODE == "patched":
            # Login password required before anything else; never accepted here.
            while True:
                conn.sendall(b"\r\n# ")
                if read_line(conn, echo=False) is None:
                    return
                time.sleep(0.3)
                conn.sendall(b"\r\n%Error: Access denied\r\n")
        conn.sendall(GREETING + b"Username> ")
        user = read_line(conn, echo=True)
        if user is None:
            return
        time.sleep(0.3)
        if MODE == "userpw":
            while True:
                conn.sendall(b"Password> ")
                if read_line(conn, echo=False) is None:
                    return
                time.sleep(0.3)
                conn.sendall(b"\r\n%Error: Invalid password\r\n")
        conn.sendall(PROMPT)
        while True:
            line = read_line(conn, echo=True)
            if line is None or line.strip().upper() in ("LOGOUT", "LO", "EXIT"):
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
