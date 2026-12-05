#!/usr/bin/env python3
"""Hughes broadband satellite modem — Install Console on TCP 1953 (CVE-2016-9497).

HN7740S / DW7000 / HN7000S/SM modems open their Install Console on TCP 1953
without asking for a credential. The console prints a header and the prompt
"Main Menu (<?/CR> for options):"; an empty line (or "?") lists the menu.
The menu layout follows the DW6000/DW7000 installer console of the Hughes
installation guides. Menu entries are never executed by the mock: selecting
one only prints "(mock) command not executed".

HUGHES_MODE
  vuln     open console, header + prompt at once -> finding.
  wait     same console behind a telnetd: proposes options (WILL ECHO,
           WILL SGA, DO TTYPE) and prints nothing until the client answers.
  wait_late  like wait, but the options are sent only ~1.5 s after connect
           (after the scanner's first 500 ms read).
  slow     header ~2.5 s after connect and the menu ~2 s after the CR
           (missed by the first reads, caught by the late reads).
  patched  fixed firmware: the console header is followed by a "Password:"
           prompt; nothing else is listed -> clean.
  nomenu   Hughes header and prompt, but CR only reprints the prompt (no
           administrative entries listed) -> clean.
"""
import os
import socket
import threading
import time

MODE = os.environ.get("HUGHES_MODE", "patched")
PORT = int(os.environ.get("CONSOLE_PORT", "1953"))

IAC, DONT, DO, WONT, WILL = 0xFF, 0xFE, 0xFD, 0xFC, 0xFB
NEGOTIATION = bytes([IAC, WILL, 1, IAC, WILL, 3, IAC, DO, 24])

HEADER = (
    b"\r\n"
    b"              Hughes Network Systems\r\n"
    b"       DW7000 Broadband Satellite Router - Install Console\r\n"
    b"\r\n"
    b"Creation Date: Mar 14 2016, 09:12:44\r\n"
    b"Current DW7000 Image Executing: Main.bin\r\n"
    b"IRU Software Version Number: 6.9.0.34\r\n"
    b"=======================================================================\r\n"
)
PROMPT = b"\r\nMain Menu (<?/CR> for options): "
MENU = (
    b"\r\n"
    b"  (a) Display Current Configuration\r\n"
    b"  (b) Display Satellite Interface Statistics\r\n"
    b"  (c) Display Main Statistics\r\n"
    b"  (d) Display Active Routing Table\r\n"
    b"  (e) Installation Menu\r\n"
    b"  (f) Final Test Menu\r\n"
    b"  (r) Gateway Reset\r\n"
    b"  (u) Gateway Unlicense\r\n"
    b"  (h) Reset History\r\n"
)


def read_line(conn, state):
    """Read one line; Telnet commands are consumed and noted."""
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        c = b[0]
        if c == IAC:
            rest = conn.recv(2)
            if len(rest) < 2:
                return None
            if rest[0] in (WONT, DONT, WILL, DO):
                state["answered"] = True
            continue
        if c == 0x0D:
            return buf.decode("latin-1")
        if c in (0x0A, 0x00):
            continue
        buf.append(c)


def wait_answer(conn):
    while True:
        b = conn.recv(1)
        if not b:
            return False
        if b[0] == IAC:
            rest = conn.recv(2)
            if len(rest) < 2:
                return False
            if rest[0] in (WONT, DONT, WILL, DO):
                return True


def console(conn):
    state = {"answered": False}
    if MODE in ("wait", "wait_late"):
        if MODE == "wait_late":
            time.sleep(1.5)
        conn.sendall(NEGOTIATION)
        if not wait_answer(conn):
            return
    if MODE == "slow":
        time.sleep(2.5)
    conn.sendall(HEADER + PROMPT)
    while True:
        line = read_line(conn, state)
        if line is None:
            return
        line = line.strip()
        if MODE == "slow":
            time.sleep(2.0)
        if line in ("", "?"):
            out = b"" if MODE == "nomenu" else MENU
        else:
            out = b"\r\n(mock) command not executed\r\n"
        conn.sendall(out + PROMPT)


def patched(conn):
    state = {"answered": False}
    conn.sendall(HEADER + b"\r\nPassword: ")
    while True:
        if read_line(conn, state) is None:
            return
        time.sleep(0.3)
        conn.sendall(b"\r\nInvalid password\r\nPassword: ")


def handle(conn):
    try:
        if MODE in ("vuln", "wait", "wait_late", "slow", "nomenu"):
            console(conn)
        else:
            patched(conn)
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
