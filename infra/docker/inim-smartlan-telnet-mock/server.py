#!/usr/bin/env python3
"""Inim SmartLAN Telnet console mock (hardcoded accounts root/pass and logout/logout).

INIM_MODE
  vuln     root/pass and logout/logout open a shell that answers "id" with a uid line; other pairs get "Login incorrect"
  patched  every pair gets "Login incorrect"
  anyuser  not this bug: any pair opens the shell (the feed's random-credential control must keep it clean)
"""
import os
import socket
import threading

MODE = os.environ.get("INIM_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
IAC = 0xFF
GOOD = {"root": "pass", "logout": "logout"}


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
        buf.append(c)
    return buf.decode("latin1")


def handle(conn):
    try:
        conn.settimeout(10)
        conn.sendall(b"\r\nSmartLAN login: ")
        user = read_line(conn)
        if user is None:
            return
        conn.sendall(b"\r\nPassword: ")
        pwd = read_line(conn)
        if pwd is None:
            return
        if MODE == "anyuser" or (MODE == "vuln" and GOOD.get(user) == pwd):
            conn.sendall(b"\r\n# ")
            cmd = read_line(conn)
            if cmd == "id":
                conn.sendall(b"\r\nuid=0(root) gid=0(root)\r\n# ")
        else:
            conn.sendall(b"\r\nLogin incorrect\r\nSmartLAN login: ")
        try:
            conn.recv(256)
        except Exception:
            pass
    except Exception:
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
