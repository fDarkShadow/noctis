#!/usr/bin/env python3
"""Avirt Gateway Suite 4.2 Telnet proxy — "dos" command prompt (CVE-2002-0134).

The Telnet proxy (port 23, NT service running as SYSTEM) needs no credentials.
At its "Ready>" prompt, "dos" drops the client into a Windows 2000 command
prompt. This mock SIMULATES that prompt with string handling only: nothing is
ever executed. "set /a <int><op><int>" is evaluated arithmetically, "ver" and
"cd" print canned text, anything else gets cmd.exe's "not recognized" error.

AVIRT_MODE
  vuln         "dos" -> cmd.exe banner + "C:\\WINNT\\system32>" prompt; "set /a"
               prints its result, as cmd.exe does at an interactive prompt.
  slow         same, but the proxy negotiates Telnet options first and every
               reply after "dos" comes ~2 s late (missed by the first read).
  prompt_only  "dos" gives the drive prompt but commands print nothing (only
               the prompt again) -> the prompt-only finding (QoD 75).
  patched      the proxy asks for credentials ("Username:"/"Password:") and
               refuses every attempt; "dos" is never reached.
  echo         not this bug: a "Ready>" line reflector (must stay clean — the
               product is never echoed and no drive prompt is shown).
"""
import os
import re
import socket
import threading
import time

MODE = os.environ.get("AVIRT_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
# Longer than the feed's 5 s first-byte wait: only its late re-reads see it.
SLOW_DELAY = 6

IAC, DO, WILL = 0xFF, 0xFD, 0xFB
# WILL ECHO, WILL SGA, DO NAWS — the client is expected to answer.
NEGOTIATION = bytes([IAC, WILL, 1, IAC, WILL, 3, IAC, DO, 31])
SET_A = re.compile(r"^\s*set\s+/a\s+(-?\d+)\s*([-+*/])\s*(-?\d+)\s*$", re.I)
PROMPT = b"C:\\WINNT\\system32>"
CMD_BANNER = (b"Microsoft Windows 2000 [Version 5.00.2195]\r\n"
              b"(C) Copyright 1985-2000 Microsoft Corp.\r\n\r\n")


def read_line(conn):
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
            if cmd[0] in (0xFB, 0xFC, 0xFD, 0xFE) and not conn.recv(1):
                return None
            continue
        if c in (0x0A, 0x0D):
            conn.settimeout(0.05)
            try:
                conn.recv(1)
            except (socket.timeout, OSError):
                pass
            conn.settimeout(None)
            break
        if c == 0x00:
            continue
        buf.append(c)
    return buf.decode("latin-1")


def cmd_exe(line):
    """Canned cmd.exe output for one line (no trailing prompt)."""
    s = line.strip()
    if not s:
        return b""
    m = SET_A.match(s)
    if m:
        a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
        if op == "/" and b == 0:
            return b"Divide by zero error.\r\n"
        v = {"+": a + b, "-": a - b, "*": a * b, "/": int(a / b) if b else 0}[op]
        return str(v).encode() + b"\r\n"
    if s.lower() == "ver":
        return b"\r\nMicrosoft Windows 2000 [Version 5.00.2195]\r\n"
    if s.lower() == "cd":
        return b"C:\\WINNT\\system32\r\n"
    word = s.split()[0].encode("latin-1", "replace")
    return (b"'" + word + b"' is not recognized as an internal or external command,\r\n"
            b"operable program or batch file.\r\n")


def dos_shell(conn, slow, silent):
    if slow:
        time.sleep(SLOW_DELAY)
    conn.sendall(CMD_BANNER + PROMPT)
    while True:
        line = read_line(conn)
        if line is None:
            return
        if line.strip().lower() == "exit":
            conn.sendall(b"\r\nReady>")
            return
        out = b"" if silent else cmd_exe(line)
        if slow:
            time.sleep(SLOW_DELAY)
        # cmd.exe with redirected input echoes the command after the prompt.
        conn.sendall(line.encode("latin-1") + b"\r\n" + out + b"\r\n" + PROMPT)


def proxy(conn):
    slow = MODE == "slow"
    if slow:
        conn.sendall(NEGOTIATION)
    conn.sendall(b"Avirt Telnet Proxy\r\nReady>")
    while True:
        line = read_line(conn)
        if line is None:
            return
        cmd = line.strip().lower()
        if cmd == "dos":
            dos_shell(conn, slow, MODE == "prompt_only")
            return
        if cmd in ("dir", "ls"):
            conn.sendall(b"\r\n AUTOEXEC.BAT  CONFIG.SYS  WINNT  Program Files\r\nReady>")
        elif cmd in ("quit", "exit"):
            return
        elif cmd:
            conn.sendall(b"\r\nUnable to connect to " + line.strip().encode("latin-1", "replace") + b"\r\nReady>")
        else:
            conn.sendall(b"\r\nReady>")


def login(conn):
    while True:
        conn.sendall(b"\r\nUsername: ")
        if read_line(conn) is None:
            return
        conn.sendall(b"Password: ")
        if read_line(conn) is None:
            return
        time.sleep(0.3)
        conn.sendall(b"\r\nAccess denied\r\n")


def echo(conn):
    conn.sendall(b"Ready>")
    while True:
        line = read_line(conn)
        if line is None:
            return
        conn.sendall(line.encode("latin-1") + b"\r\nReady>")


def handle(conn):
    try:
        if MODE in ("vuln", "slow", "prompt_only"):
            proxy(conn)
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
