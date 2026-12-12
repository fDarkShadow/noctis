#!/usr/bin/env python3
"""IMAP mock that serves files as mailboxes (CVE-2002-1782).

WUIMAP_MODE:
  vuln     LOGIN scanner/s3cret works; SELECT "/etc/group" is OK and FETCH 1 rfc822 returns the file; any other
           path is refused (NO).
  patched  LOGIN works but every SELECT of a path outside INBOX is refused (NO).
  blanket  honeypot: every SELECT is OK and every FETCH returns the same group-file content.
WUIMAP_USER / WUIMAP_PASS: the accepted account (default scanner / s3cret).
IMAP_PORT: listening port (default 143).
"""
import os
import re
import socket
import threading

MODE = os.environ.get("WUIMAP_MODE", "patched")
USER = os.environ.get("WUIMAP_USER", "scanner")
PASS = os.environ.get("WUIMAP_PASS", "s3cret")
PORT = int(os.environ.get("IMAP_PORT", "143"))
GROUP = b"root:x:0:\r\ndaemon:x:1:\r\nbin:x:2:\r\nsys:x:3:\r\nscanner:x:1000:\r\n"


def handle(conn):
    f = conn.makefile("rb")
    selected = None
    try:
        conn.sendall(b"* OK [CAPABILITY IMAP4REV1 AUTH=PLAIN] noctis IMAP4rev1 ready\r\n")
        while True:
            line = f.readline()
            if not line:
                break
            text = line.decode("utf-8", "replace").strip()
            parts = text.split(None, 2)
            if len(parts) < 2:
                continue
            tag, cmd = parts[0], parts[1].upper()
            rest = parts[2] if len(parts) > 2 else ""
            if cmd == "LOGIN":
                args = rest.split()
                if len(args) == 2 and args[0] == USER and args[1] == PASS:
                    conn.sendall(f"{tag} OK LOGIN completed\r\n".encode())
                else:
                    conn.sendall(f"{tag} NO LOGIN failed\r\n".encode())
            elif cmd == "SELECT":
                path = rest.strip().strip('"')
                if MODE == "blanket" or (MODE == "vuln" and path == "/etc/group") or path.upper() == "INBOX":
                    selected = path
                    conn.sendall(b"* 1 EXISTS\r\n" + f"{tag} OK [READ-ONLY] SELECT completed\r\n".encode())
                else:
                    selected = None
                    conn.sendall(f"{tag} NO Unable to open {path}\r\n".encode())
            elif cmd == "FETCH":
                if selected is not None and selected.upper() != "INBOX":
                    conn.sendall(b"* 1 FETCH (RFC822 {%d}\r\n" % len(GROUP) + GROUP + b")\r\n"
                                 + f"{tag} OK FETCH completed\r\n".encode())
                else:
                    conn.sendall(f"{tag} NO No mailbox selected\r\n".encode())
            elif cmd == "LOGOUT":
                conn.sendall(b"* BYE\r\n" + f"{tag} OK LOGOUT completed\r\n".encode())
                break
            else:
                conn.sendall(f"{tag} BAD unknown command\r\n".encode())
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
