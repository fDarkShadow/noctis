#!/usr/bin/env python3
"""rlogin daemon detection mock (TCP 513, no CVE). Reserved source ports are not enforced.

RLOGIN_MODE:
  vuln     NUL status byte, then a "Password: " prompt
  slow     the prompt arrives 1.2 s after the status byte (second read must pick it up)
  nopass   NUL status byte, then a "Last login:" banner and shell prompt (trusted client)
  nonul    "Password: " prompt WITHOUT the leading NUL status byte (must not be reported)
  echo     sends the start-up bytes back (honeypot)
  patched  accepts the connection and closes it without a reply
  other    answers with an unrelated text greeting
"""
import os
import socket
import threading
import time

MODE = os.environ.get("RLOGIN_MODE", "patched")
PORT = int(os.environ.get("RLOGIN_PORT", "513"))


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(2048)
        if not data.startswith(b"\x00root\x00"):
            return
        if MODE == "vuln":
            c.sendall(b"\x00Password: ")
        elif MODE == "slow":
            c.sendall(b"\x00")
            time.sleep(1.2)
            c.sendall(b"Password: ")
        elif MODE == "nopass":
            c.sendall(b"\x00Last login: Tue Dec 15 10:00:00 from 10.0.0.1\r\nroot@host:~# ")
        elif MODE == "nonul":
            c.sendall(b"Password: ")
        elif MODE == "echo":
            c.sendall(data)
        elif MODE == "other":
            c.sendall(b"220 hello rlogin Password\r\n")
        time.sleep(0.5)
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
