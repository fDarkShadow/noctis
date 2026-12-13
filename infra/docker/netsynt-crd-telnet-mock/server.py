#!/usr/bin/env python3
"""Netsynt CRD voice router Telnet CLI mock.

NETSYNT_MODE
  vuln     the password "netsynt" opens the command line ("Type Help to display the list of commands")
  patched  that password is refused
  anypass  any password opens the command line (the random-password control must keep it clean)
"""
import os
import socket
import threading

MODE = os.environ.get("NETSYNT_MODE", "patched")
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
        conn.sendall(b"\r\nNetsynt CRD voice router\r\nPassword: ")
        while True:
            pw = read_line(conn)
            if pw is None:
                return
            if MODE == "anypass" or (MODE == "vuln" and pw.strip() == "netsynt"):
                conn.sendall(b"\r\nType Help to display the list of commands\r\nCRD> ")
                while read_line(conn) is not None:
                    conn.sendall(b"CRD> ")
                return
            conn.sendall(b"\r\nWrong password\r\nPassword: ")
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
