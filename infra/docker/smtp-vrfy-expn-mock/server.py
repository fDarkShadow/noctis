#!/usr/bin/env python3
"""SMTP control-channel mock for the VRFY / EXPN user-enumeration check.

vuln:    VRFY/EXPN root -> 250, unknown user -> 550 (users can be enumerated).
patched: VRFY -> 252 (cannot verify), EXPN -> 502 (disabled).
accept:  every VRFY/EXPN answers 250 whatever the name (no enumeration possible).
"""
import os
import socket
import threading

MODE = os.environ.get("SMTP_MODE", "patched")
PORT = int(os.environ.get("SMTP_PORT", "25"))


def reply(cmd):
    upper = cmd.upper()
    if upper.startswith("EHLO") or upper.startswith("HELO"):
        return b"250-mail.noctis-mock Hello\r\n250 VRFY\r\n"
    if upper.startswith("VRFY") or upper.startswith("EXPN"):
        verb = upper[:4]
        arg = cmd[4:].strip().lower()
        if MODE == "accept":
            return b"250 2.1.5 <" + arg.encode() + b">\r\n"
        if MODE == "vuln":
            if arg == "root":
                return b"250 2.1.5 root <root@mail.noctis-mock>\r\n"
            return b"550 5.1.1 " + arg.encode() + b"... User unknown\r\n"
        if verb == "VRFY":
            return b"252 2.5.2 Cannot VRFY user, but will accept message\r\n"
        return b"502 5.5.1 EXPN not available\r\n"
    if upper.startswith("QUIT"):
        return b"221 2.0.0 Bye\r\n"
    return b"502 5.5.2 Command not implemented\r\n"


def handle(conn):
    conn.sendall(b"220 mail.noctis-mock ESMTP ready\r\n")
    f = conn.makefile("rb")
    try:
        while True:
            line = f.readline()
            if not line:
                break
            out = reply(line.decode("utf-8", "replace").strip())
            conn.sendall(out)
            if out.startswith(b"221"):
                break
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
