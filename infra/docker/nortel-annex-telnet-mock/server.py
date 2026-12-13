#!/usr/bin/env python3
"""Nortel/Bay/Xylogics Annex Telnet console mock (default superuser password).

Greets with "Annex Communications Server", "cli" opens the "annex:" prompt, "su" asks for a password and the
server's own IP address (here 127.0.0.1) opens the "annex#" superuser prompt. Pure protocol simulation.

ANNEX_MODE
  vuln       the IP address is accepted as superuser password; anything else re-prompts.
  patched    the superuser password was changed: the IP address is refused like any other.
  acceptall  every superuser password opens "annex#" (the feed's random password control must suppress it).
  netlogin   the console asks for a Login: first (a different configuration, never probed).
"""
import os
import socket
import threading

MODE = os.environ.get("ANNEX_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
IP = "127.0.0.1"
IAC = 0xFF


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
                if c == 0x0A:
                    return ""
                continue
            break
        buf.append(c)
    return buf.decode("utf-8", "replace")


def handle(conn):
    try:
        conn.sendall(b"\r\nBay Networks Annex Communications Server R12.0\r\n")
        state = "greet"
        while True:
            line = read_line(conn)
            if line is None:
                return
            if state == "greet":
                if MODE == "netlogin":
                    conn.sendall(b"\r\nNetLogin: ")
                    continue
                if line == "":
                    conn.sendall(b"\r\nAnnex Communications Server\r\n")
                elif line == "cli":
                    conn.sendall(b"\r\nannex: ")
                    state = "cli"
            elif state == "cli":
                if line == "su":
                    conn.sendall(b"\r\nPassword:")
                    state = "pw"
                else:
                    conn.sendall(b"\r\nannex: ")
            elif state == "pw":
                if MODE == "acceptall" or (MODE == "vuln" and line == IP):
                    conn.sendall(b"\r\nannex# ")
                    state = "root"
                else:
                    conn.sendall(b"\r\nPassword:")
            else:
                conn.sendall(b"\r\nannex# ")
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
