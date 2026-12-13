#!/usr/bin/env python3
"""Nortel BayStack switch Telnet console mock (raw TCP, one thread per connection).

The console greets with "Ctrl-Y to begin"; Ctrl-Y (0x19) opens the "Enter Password:" prompt, or the
"P Configuration" main menu when no password is set.

NORTEL_MODE
  secure     the password "secure" opens the main menu
  user       the password "user" opens the main menu
  nopass     no password: Ctrl-Y opens the main menu directly
  patched    a strong password protects the console (the defaults are refused)
  acceptall  honeypot: any password opens the main menu
NORTEL_LOGIN_PROMPT=1  the greeting shows a "Login:" prompt (a different console, to be skipped)
"""
import os
import socket
import threading

MODE = os.environ.get("NORTEL_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
LOGIN_PROMPT = os.environ.get("NORTEL_LOGIN_PROMPT", "0") == "1"
MENU = b"\r\n  BayStack Main Menu\r\n  IP Configuration/Setup\r\n  SNMP P Configuration\r\n"
GOOD = {"secure": "secure", "user": "user"}.get(MODE)


def handle(conn):
    try:
        conn.sendall(b"\xff\xfb\x01\r\n  Press Ctrl-Y to begin session..." + (b"\r\nLogin: " if LOGIN_PROMPT else b""))
        buf = b""
        asked = False
        while True:
            d = conn.recv(256)
            if not d:
                return
            buf += d
            if not asked:
                if b"\x19" not in buf:
                    continue
                buf = buf.split(b"\x19", 1)[1].lstrip(b"\xf0")
                if MODE == "nopass":
                    conn.sendall(MENU)
                    return
                conn.sendall(b"\r\nEnter Password: ")
                asked = True
                if not buf:
                    continue
            if b"\r" in buf or b"\n" in buf:
                line = buf.replace(b"\n", b"\r").split(b"\r", 1)[0].decode("latin-1").strip()
                buf = b""
                if MODE == "acceptall" or (GOOD is not None and line == GOOD):
                    conn.sendall(MENU)
                    return
                conn.sendall(b"\r\nIncorrect password.\r\nEnter Password: ")
    except OSError:
        pass
    finally:
        conn.close()


def main():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
