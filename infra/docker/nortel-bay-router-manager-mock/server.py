#!/usr/bin/env python3
"""Nortel (Bay Networks) router Telnet console mock.

BAY_MODE
  vuln     user "Manager" gets a "$" prompt without a password; other names get "Login incorrect".
  patched  every name is asked for a password.
  anyuser  not this bug: any name reaches a "$" prompt (must stay clean).
"""
import os
import socket
import threading

MODE = os.environ.get("BAY_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))


def handle(conn):
    try:
        conn.settimeout(10)
        conn.sendall(b"\r\n\r\nBay Networks, Inc. Router\r\n\r\nLogin: ")
        buf = b""
        while b"\n" not in buf:
            d = conn.recv(256)
            if not d:
                return
            buf += d
        user = buf.split(b"\n")[0].strip().decode("latin1")
        if MODE == "anyuser":
            conn.sendall(b"\r\nBay Networks console\r\n$ ")
        elif MODE == "vuln" and user == "Manager":
            conn.sendall(b"\r\nBay Networks console\r\n$ ")
        elif MODE == "vuln":
            conn.sendall(b"\r\nLogin incorrect\r\nLogin: ")
        else:
            conn.sendall(b"\r\nPassword: ")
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
