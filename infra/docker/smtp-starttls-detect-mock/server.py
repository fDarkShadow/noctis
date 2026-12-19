#!/usr/bin/env python3
"""SMTP STARTTLS mock (TCP 25, no CVE).

SMTP_MODE
  vuln     greets 220, EHLO advertises STARTTLS, "STARTTLS" -> "220 2.0.0 Ready to start TLS"
  patched  greets 220, EHLO does not advertise it, "STARTTLS" -> "502 5.5.1 STARTTLS not supported"
  always   another service: every line, including the greeting, is answered "220 ok" (no 250 to EHLO)
  other    greets with an IMAP-style "* OK" line and answers every line "220 ignored"
  silent   accepts the connection and sends nothing
SMTP_PORT  listening port (default 25)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("SMTP_MODE", "patched")
PORT = int(os.environ.get("SMTP_PORT", "25"))


def handle(conn):
    try:
        conn.settimeout(10)
        if MODE == "silent":
            time.sleep(8)
            return
        if MODE == "other":
            conn.sendall(b"* OK IMAP4rev1 ready\r\n")
        else:
            conn.sendall(b"220 mail.example.org ESMTP Mock\r\n")
        buf = b""
        while True:
            data = conn.recv(4096)
            if not data:
                return
            buf += data
            while b"\r\n" in buf:
                line, buf = buf.split(b"\r\n", 1)
                cmd = line.strip().upper()
                if cmd.startswith(b"QUIT"):
                    conn.sendall(b"221 2.0.0 Bye\r\n")
                    return
                if MODE in ("always", "other"):
                    conn.sendall(b"220 ignored\r\n")
                elif cmd.startswith(b"EHLO"):
                    if MODE == "vuln":
                        conn.sendall(b"250-mail.example.org\r\n250-STARTTLS\r\n250 8BITMIME\r\n")
                    else:
                        conn.sendall(b"250-mail.example.org\r\n250 8BITMIME\r\n")
                elif cmd.startswith(b"STARTTLS"):
                    if MODE == "vuln":
                        conn.sendall(b"220 2.0.0 Ready to start TLS\r\n")
                    else:
                        conn.sendall(b"502 5.5.1 STARTTLS not supported\r\n")
                else:
                    conn.sendall(b"500 5.5.1 unknown command\r\n")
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
