#!/usr/bin/env python3
"""RaidenMAILD SMTP / POP3 greeting mock (CVE-2024-7693).

RM_MODE: vuln (5.01), old3 (4.9.5), patched (5.02), current (5.8.3), other (another mail server).
The listening port (MAIL_PORT, 25 or 110) picks the protocol.
"""
import os
import socket
import threading

MODE = os.environ.get("RM_MODE", "patched")
PORT = int(os.environ.get("MAIL_PORT", "25"))
VERSION = {"vuln": "5.01", "old3": "4.9.5", "patched": "5.02", "current": "5.8.3"}.get(MODE)


def greeting():
    pop = PORT == 110
    if VERSION is None:
        return "+OK Dovecot 2.3.1 ready.\r\n" if pop else "220 mail.example.test ESMTP Postfix 3.5.1\r\n"
    if pop:
        return "+OK Welcome to RaidenMAILD POP3 service v%s, ready.\r\n" % VERSION
    return "220 mail.example.test Welcome to RaidenMAILD ESMTP service v%s, ready.\r\n" % VERSION


def session(conn):
    try:
        conn.sendall(greeting().encode())
        while conn.recv(4096):
            conn.sendall(b"-ERR unknown\r\n" if PORT == 110 else b"502 Command not implemented\r\n")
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
        threading.Thread(target=session, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
