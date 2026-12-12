#!/usr/bin/env python3
"""Techboard / Syac backdoor service mock (TCP 7339, no CVE).

SYAC_MODE:
  vuln     "KNOCK-KNOCK-ANYONETHERE?\0" is answered with 12 bytes ending in 00 0a ae 60;
           any other input is not answered
  patched  nothing is answered
  blanket  every connection gets the same 12 bytes whatever it sends (honeypot)
"""
import os
import socket
import threading

MODE = os.environ.get("SYAC_MODE", "patched")
PORT = int(os.environ.get("SYAC_PORT", "7339"))
REPLY = bytes.fromhex("0000000000000000000aae60")
KNOCK = b"KNOCK-KNOCK-ANYONETHERE?\x00"


def handle(c):
    try:
        c.settimeout(5)
        if MODE == "blanket":
            c.recv(256)
            c.sendall(REPLY)
        elif MODE == "vuln":
            data = c.recv(256)
            if data == KNOCK:
                c.sendall(REPLY)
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
