#!/usr/bin/env python3
"""NNTP STARTTLS mock (TCP 119, no CVE).

NNTP_MODE
  vuln     greets with "200 ..." and answers STARTTLS with "382 Continue with TLS negotiation"
  patched  greets with "200 ..." and answers STARTTLS with "502 Command unavailable"
  other    another service: greets with an SMTP-style "220" line, answers 500
  silent   accepts the connection and sends nothing
NNTP_PORT  listening port (default 119)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("NNTP_MODE", "patched")
PORT = int(os.environ.get("NNTP_PORT", "119"))


def handle(conn):
    try:
        conn.settimeout(10)
        if MODE in ("vuln", "patched"):
            conn.sendall(b"200 news.example.org InterNetNews NNRP server INN 2.5.5 ready (posting ok)\r\n")
            cmd = conn.recv(4096).upper()
            if MODE == "vuln" and cmd.startswith(b"STARTTLS"):
                conn.sendall(b"382 Continue with TLS negotiation\r\n")
            else:
                conn.sendall(b"502 Command unavailable\r\n")
        elif MODE == "other":
            conn.sendall(b"220 mail.example.org ESMTP ready\r\n")
            conn.recv(4096)
            conn.sendall(b"500 unrecognized command\r\n")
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
