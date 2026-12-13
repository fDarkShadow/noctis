#!/usr/bin/env python3
"""Seagate Central FTP mock (passwordless root).

SEAGATE_MODE: vuln (root with an empty password logs in; other users refused) | patched (root needs a
password) | blanket (honeypot: every login is accepted) | other (vuln behaviour behind another
product's greeting)
"""
import os
import socket
import threading

MODE = os.environ.get("SEAGATE_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
GREETING = b"220 Welcome to Seagate Central\r\n"
if MODE == "other":
    GREETING = b"220 ProFTPD Server ready.\r\n"


def handle(c):
    f = c.makefile("rwb", buffering=0)
    user = ""
    try:
        c.settimeout(10)
        f.write(GREETING)
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.decode(errors="replace").strip()
            verb, _, arg = cmd.partition(" ")
            verb = verb.upper()
            if verb == "USER":
                user = arg
                f.write(b"331 Password required\r\n")
            elif verb == "PASS":
                ok = MODE == "blanket" or (MODE in ("vuln", "other") and user == "root" and arg == "")
                f.write(b"230 Login successful\r\n" if ok else b"530 Login incorrect\r\n")
            elif verb == "QUIT":
                f.write(b"221 Goodbye\r\n")
                break
            else:
                f.write(b"500 Unknown command\r\n")
    except OSError:
        pass
    finally:
        c.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
