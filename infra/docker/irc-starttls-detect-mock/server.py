#!/usr/bin/env python3
"""IRC STARTTLS mock (TCP 6667, no CVE).

IRC_MODE
  vuln     answers "STARTTLS" with "670 * :STARTTLS successful, go ahead with TLS handshake"
  patched  answers "STARTTLS" with "421 * STARTTLS :Unknown command"
  echo     reflects every received line (a reflector must not be reported)
  silent   accepts the connection and sends nothing
IRC_PORT  listening port (default 6667)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("IRC_MODE", "patched")
PORT = int(os.environ.get("IRC_PORT", "6667"))


def handle(conn):
    try:
        conn.settimeout(10)
        if MODE in ("vuln", "patched"):
            f = conn.makefile("rb")
            for raw in f:
                if raw.strip().upper() == b"STARTTLS" and MODE == "vuln":
                    conn.sendall(b":irc.example.org 670 * :STARTTLS successful, go ahead with TLS handshake\r\n")
                else:
                    conn.sendall(b":irc.example.org 421 * " + raw.strip().split(b" ")[0] + b" :Unknown command\r\n")
        elif MODE == "echo":
            f = conn.makefile("rb")
            for raw in f:
                conn.sendall(raw)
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
