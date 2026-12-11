#!/usr/bin/env python3
"""deepOfix SMTP mock for CVE-2013-6796 (AUTH LOGIN NUL-password bypass).

vuln:    AUTH LOGIN for "admin" with the password "\\0" (base64 AA==) -> 235.
patched: the same login -> 535 authentication failed.
Only the envelope/AUTH dialogue is modelled; no mail is ever accepted.
"""
import base64
import os
import socket
import threading

VULN = os.environ.get("DEEPOFIX_MODE", "patched") == "vuln"
PORT = int(os.environ.get("SMTP_PORT", "25"))


def handle(conn):
    conn.sendall(b"220 mail.noctis-mock ESMTP\r\n")
    f = conn.makefile("rb")
    state, user = None, None
    try:
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.decode("utf-8", "replace").strip()
            upper = cmd.upper()
            if state == "user":
                user = base64.b64decode(cmd + "=" * (-len(cmd) % 4)) if cmd else b""
                state = "pass"
                conn.sendall(b"334 UGFzc3dvcmQ6\r\n")
            elif state == "pass":
                pw = base64.b64decode(cmd + "=" * (-len(cmd) % 4)) if cmd else b""
                state = None
                if VULN and user == b"admin" and pw == b"\x00":
                    conn.sendall(b"235 nice to meet you\r\n")
                else:
                    conn.sendall(b"535 5.7.8 authentication failed\r\n")
            elif upper.startswith("EHLO") or upper.startswith("HELO"):
                conn.sendall(b"250-mail.noctis-mock\r\n250-AUTH LOGIN PLAIN\r\n250 8BITMIME\r\n")
            elif upper == "AUTH LOGIN":
                state = "user"
                conn.sendall(b"334 VXNlcm5hbWU6\r\n")
            elif upper.startswith("QUIT"):
                conn.sendall(b"221 Bye\r\n")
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
