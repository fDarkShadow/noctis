#!/usr/bin/env python3
"""Huawei VRP Telnet console mock.

VRP_MODE
  vuln     admin / Admin@123 and super / sp-admin reach the console; display version prints the VRP banner
  patched  every login is refused with "Error: Authentication fail"
  anypass  any password reaches the console (the control must keep it clean)
  other    not a VRP console: the greeting says "device login:"
"""
import os
import socket
import threading

MODE = os.environ.get("VRP_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
IAC = 0xFF
ACCOUNTS = {"admin": "Admin@123", "super": "sp-admin"}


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
        greeting = (b"Username:" if MODE != "other" else b"device login: ")
        conn.sendall(b"\r\nWarning: Telnet is not a secure protocol, and it is recommended to use Stelnet.\r\n\r\n"
                     b"Login authentication\r\n\r\n\r\n" + greeting if MODE != "other" else b"\r\n" + greeting)
        while True:
            user = read_line(conn)
            if user is None:
                return
            conn.sendall(b"Password: ")
            pw = read_line(conn)
            if pw is None:
                return
            ok = MODE == "anypass" or (MODE == "vuln" and ACCOUNTS.get(user.strip()) == pw.strip())
            if not ok:
                conn.sendall(b"\r\nError: Authentication fail\r\n\r\n" + greeting)
                continue
            conn.sendall(b"\r\n<Huawei>")
            while True:
                cmd = read_line(conn)
                if cmd is None:
                    return
                cmd = cmd.strip()
                if cmd == "display version":
                    conn.sendall(b"Huawei Versatile Routing Platform Software\r\nVRP (R) software, Version 5.170 (S5700 V200R010C00SPC600)\r\n<Huawei>")
                else:
                    conn.sendall(b"Error: Unrecognized command found at '^' position.\r\n<Huawei>")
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
