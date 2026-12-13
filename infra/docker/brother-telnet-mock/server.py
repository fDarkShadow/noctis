#!/usr/bin/env python3
"""Brother print server Telnet console mock.

BROTHER_MODE
  vuln     password "access" (or none) reaches the console; `show version` names Brother
  patched  any other password than a site-specific one is refused; the default one is rejected
  other    same greeting, but the console is not a Brother one (no product string)
"""
import os
import socket
import threading

MODE = os.environ.get("BROTHER_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
IAC = 0xFF


def read_line(conn):
    buf = []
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
            return "".join(buf)
        if c:
            buf.append(chr(c))


def handle(conn):
    try:
        conn.sendall(b"\r\nWelcome. Type <return>, enter password at # prompt\r\n")
        authed = False
        while True:
            line = read_line(conn)
            if line is None:
                return
            line = line.strip()
            if not authed:
                if MODE in ("vuln", "other") and line == "access":
                    authed = True
                    conn.sendall(b"User Access Verification\r\n> ")
                else:
                    conn.sendall(b"# ")
                continue
            if line == "show version":
                if MODE == "vuln":
                    conn.sendall(b"Brother NC-6400h, Firmware Ver.1.12 (09.05.20)\r\n> ")
                else:
                    conn.sendall(b"Print server V1.0\r\n> ")
            else:
                conn.sendall(b"> ")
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
