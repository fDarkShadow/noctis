#!/usr/bin/env python3
"""RAD IPmux-2L Telnet console mock (default account SU / 1234).

Pure protocol simulation: the console greets with an "IPmux-2L" banner and a "user name:" prompt,
asks for a password and, on a successful login, shows the "main menu" (Inventory, Configuration...).
It reads user name and password from one pipelined frame, like the real console does.

IPMUX_MODE
  vuln     SU / 1234 opens the main menu.
  patched  the password was changed: SU / 1234 is refused.
  menuall  a broken console that shows the main menu for ANY login (the random-password control
           must suppress the finding).
  echo     not this bug: a reflector that names the product and sends back every line.
"""
import os
import socket
import sys
import threading

MODE = os.environ.get("IPMUX_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
IAC = 0xFF
BANNER = b"\r\n  IPmux-2L  TDM Pseudowire Access Gateway\r\n\r\nuser name: "
MENU = (b"\r\n  IPmux-2L                          main menu\r\n\r\n"
        b"  1. Inventory\r\n  2. Configuration\r\n  3. Monitoring\r\n  4. Diagnostics\r\n\r\n> ")


def read_line(conn):
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        c = b[0]
        if c == IAC:
            if len(conn.recv(2)) < 2:
                return None
            continue
        if c in (0x0A, 0x0D):
            if not buf:
                continue
            break
        if c == 0:
            continue
        buf.append(c)
    return buf.decode("latin-1")


def handle(conn):
    try:
        conn.sendall(BANNER)
        if MODE == "echo":
            while True:
                line = read_line(conn)
                if line is None:
                    return
                conn.sendall(line.encode("latin-1") + b"\r\nIPmux-2L echo: ")
        user = read_line(conn)
        if user is None:
            return
        conn.sendall(b"password: ")
        pw = read_line(conn)
        if pw is None:
            return
        print("login received: %r / %r" % (user, pw), file=sys.stderr, flush=True)
        if MODE == "menuall" or (MODE == "vuln" and user == "SU" and pw == "1234"):
            conn.sendall(MENU)
            while read_line(conn) is not None:
                conn.sendall(MENU)
        else:
            conn.sendall(b"\r\nlogin incorrect\r\n")
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
