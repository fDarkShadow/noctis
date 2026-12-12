#!/usr/bin/env python3
"""NEC Enterprise Server iSP console mock (Telnet, TCP 5001).

ISP_MODE:
  vuln     user spfw + password nec log in; any other password is refused.
  patched  the built-in password is refused (the password prompt still appears).
  blanket  accept-any console: every password logs in (the random-password control must keep it clean).
  other    a different console without the "Integrated Service Processor" greeting.
ISP_PORT: listening port (default 5001). ISP_NEGOTIATE=1: the greeting only appears after the client answers the
Telnet option negotiation (IAC WONT ...).
"""
import os
import socket
import threading

MODE = os.environ.get("ISP_MODE", "patched")
PORT = int(os.environ.get("ISP_PORT", "5001"))
NEGOTIATE = os.environ.get("ISP_NEGOTIATE", "") == "1"


def readline(conn):
    buf = b""
    while True:
        ch = conn.recv(1)
        if not ch:
            return None
        if ch == b"\xff":
            conn.recv(2)
            continue
        if ch == b"\n":
            return buf.decode("latin-1").strip()
        if ch != b"\r":
            buf += ch


def handle(conn):
    try:
        conn.settimeout(10)
        if NEGOTIATE:
            conn.sendall(b"\xff\xfd\x18")
            conn.recv(3)
        greet = "Integrated Service Processor\r\niSP login: " if MODE != "other" else "Welcome to console\r\nlogin: "
        conn.sendall(greet.encode())
        user = readline(conn)
        if user is None:
            return
        conn.sendall(b"iSP password: " if MODE != "other" else b"Password: ")
        pw = readline(conn)
        if pw is None:
            return
        ok = MODE == "blanket" or (MODE == "vuln" and user == "spfw" and pw == "nec")
        if ok:
            conn.sendall(b"\r\nWelcome to Integrated Service Processor\r\niSP FW version 2.31\r\niSP> ")
        else:
            conn.sendall(b"\r\nLogin incorrect\r\niSP login: ")
        conn.settimeout(1)
        try:
            conn.recv(64)
        except OSError:
            pass
    except OSError:
        pass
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
