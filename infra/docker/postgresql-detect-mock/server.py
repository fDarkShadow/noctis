#!/usr/bin/env python3
"""PostgreSQL startup-message detection mock (TCP 5432, no CVE).

PGD_MODE:
  vuln     answers the StartupMessage with an AuthenticationMD5Password request (type R, code 5, 4-byte salt)
  fatal    answers with a FATAL ErrorResponse (28000, no pg_hba.conf entry)
  badfatal FATAL error response without an SQLSTATE field (must not be reported)
  badlen   authentication request whose length word does not match the frame (must not be reported)
  badcode  R message with an unknown authentication code (must not be reported)
  echo     sends the startup message back unchanged (honeypot)
  patched  accepts the connection and closes it without a reply
  other    answers with an unrelated text greeting
"""
import os
import socket
import threading

MODE = os.environ.get("PGD_MODE", "patched")
PORT = int(os.environ.get("PGD_PORT", "5432"))


def auth(code=5, extra=b"\x01\x02\x03\x04", lie=0):
    body = code.to_bytes(4, "big") + extra
    return b"R" + (len(body) + 4 + lie).to_bytes(4, "big") + body


def fatal(sqlstate=True):
    body = b"SFATAL\x00VFATAL\x00" + (b"C28000\x00" if sqlstate else b"") + b"Mno pg_hba.conf entry for host\x00Fauth.c\x00\x00"
    return b"E" + (len(body) + 4).to_bytes(4, "big") + body


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(2048)
        if len(data) < 8 or data[4:8] != b"\x00\x03\x00\x00":
            return
        if MODE == "vuln":
            c.sendall(auth())
        elif MODE == "fatal":
            c.sendall(fatal())
        elif MODE == "badfatal":
            c.sendall(fatal(False))
        elif MODE == "badlen":
            c.sendall(auth(lie=40))
        elif MODE == "badcode":
            c.sendall(auth(code=77))
        elif MODE == "echo":
            c.sendall(data)
        elif MODE == "other":
            c.sendall(b"220 hello postgresql\r\n")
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
