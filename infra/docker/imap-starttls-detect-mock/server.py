#!/usr/bin/env python3
"""IMAP STARTTLS mock (TCP 143, no CVE).

IMAP_MODE
  vuln     greets "* OK IMAP4rev1 ready" and answers "A01 STARTTLS" with "A01 OK Begin TLS negotiation now"
  patched  same greeting, answers STARTTLS with "A01 BAD STARTTLS not available"
  other    another service: greets with an SMTP-style "220" line and echoes a line starting with the tag + " OK"
  silent   accepts the connection and sends nothing
IMAP_PORT  listening port (default 143)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("IMAP_MODE", "patched")
PORT = int(os.environ.get("IMAP_PORT", "143"))


def handle(conn):
    try:
        conn.settimeout(10)
        if MODE in ("vuln", "patched"):
            conn.sendall(b"* OK IMAP4rev1 Mock ready\r\n")
            cmd = conn.recv(4096).strip().upper().split(b" ")
            tag = cmd[0] if cmd and cmd[0] else b"*"
            if MODE == "vuln" and len(cmd) > 1 and cmd[1] == b"STARTTLS":
                conn.sendall(tag + b" OK Begin TLS negotiation now\r\n")
            else:
                conn.sendall(tag + b" BAD STARTTLS not available\r\n")
        elif MODE == "other":
            conn.sendall(b"220 mail.example.org ESMTP ready\r\n")
            cmd = conn.recv(4096).strip().split(b" ")
            conn.sendall(cmd[0] + b" OK ignored\r\n")
        elif MODE == "silent":
            time.sleep(8)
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
