#!/usr/bin/env python3
"""Sendmail SMTP envelope mock for the mail-relay check (CVE-2002-1278 / CVE-2003-0285).

vuln:     RCPT TO for any recipient -> 250 (open relay).
percent:  only the %-hack form (user%domain@server / [ip]) is relayed; a plain
          external recipient is refused with 550 Relaying denied.
patched:  external recipients refused (550 5.7.1 Relaying denied).
nosendmail: open relay behind a non-Sendmail greeting — must give no finding.
Only EHLO/MAIL/RCPT/QUIT are modelled; DATA is never accepted.
"""
import os
import re
import socket
import threading

MODE = os.environ.get("SENDMAIL_RELAY_MODE", "patched")
PORT = int(os.environ.get("SMTP_PORT", "25"))
HOST = "mail.noctis-mock"
GREETING = "ESMTP Postfix" if MODE == "nosendmail" else "ESMTP Sendmail 8.11.6"


def relays(rcpt):
    if MODE in ("vuln", "nosendmail"):
        return True
    local = rcpt.lower().endswith("@" + HOST) or re.search(r"@\[[0-9.]+\]$", rcpt)
    if MODE == "percent":
        return bool(local) and "%" in rcpt
    return False


def handle(conn):
    conn.sendall(f"220 {HOST} {GREETING}; ready\r\n".encode())
    f = conn.makefile("rb")
    try:
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.decode("utf-8", "replace").strip()
            up = cmd.upper()
            if up.startswith(("EHLO", "HELO")):
                conn.sendall(f"250-{HOST} Hello\r\n250 SIZE\r\n".encode())
            elif up.startswith("MAIL FROM"):
                conn.sendall(b"250 2.1.0 Sender ok\r\n")
            elif up.startswith("RCPT TO"):
                m = re.search(r"<(.*)>", cmd)
                rcpt = m.group(1) if m else ""
                if relays(rcpt):
                    conn.sendall(b"250 2.1.5 Recipient ok\r\n")
                else:
                    conn.sendall(b"550 5.7.1 Relaying denied\r\n")
            elif up.startswith("QUIT"):
                conn.sendall(b"221 2.0.0 Bye\r\n")
                break
            else:
                conn.sendall(b"502 5.5.2 Command not implemented\r\n")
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
