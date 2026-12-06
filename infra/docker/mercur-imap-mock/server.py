#!/usr/bin/env python3
"""MERCUR Mailserver / Messaging IMAP4 mock — CVE-2006-1255.

Raw IMAP on TCP/143 (no HTTP): sends the MERCUR greeting, then answers
CAPABILITY / LOGOUT and refuses everything else. It never crashes — the feed
only reads the greeting.

MERCUR_MODE
  vuln     MERCUR Messaging 5.0 SP3 greeting "(v5.00.14 Win32)".
  patched  a later release, "(v5.20.06 Win32)".
MERCUR_GREETING  replaces the whole greeting line (without "* OK " / CRLF), to
                 run other versions or a non-MERCUR IMAP server.
"""
import os
import socket
import threading

MODE = os.environ.get("MERCUR_MODE", "patched")
PORT = int(os.environ.get("IMAP_PORT", "143"))

DEFAULT = {
    "vuln": "mail.example.local IMAP4rev1 MERCUR IMAP4-Server (v5.00.14 Win32) ready",
    "patched": "mail.example.local IMAP4rev1 MERCUR IMAP4-Server (v5.20.06 Win32) ready",
}
GREETING = os.environ.get("MERCUR_GREETING") or DEFAULT.get(MODE, DEFAULT["patched"])


def handle(conn):
    f = conn.makefile("rb")
    try:
        conn.sendall(f"* OK {GREETING}\r\n".encode())
        while True:
            line = f.readline(4096)
            if not line:
                break
            parts = line.decode("latin-1").split()
            if not parts:
                continue
            tag = parts[0]
            cmd = parts[1].upper() if len(parts) > 1 else ""
            if cmd == "CAPABILITY":
                conn.sendall(f"* CAPABILITY IMAP4rev1 AUTH=LOGIN\r\n{tag} OK CAPABILITY completed\r\n".encode())
            elif cmd == "LOGOUT":
                conn.sendall(f"* BYE MERCUR IMAP4-Server logging out\r\n{tag} OK LOGOUT completed\r\n".encode())
                break
            else:
                conn.sendall(f"{tag} NO command refused\r\n".encode())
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
