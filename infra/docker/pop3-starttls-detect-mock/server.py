#!/usr/bin/env python3
"""POP3 STLS mock (TCP 110, no CVE). Listens on POP3_PORT (default 110).

POP3_MODE:
  vuln     "+OK" greeting; STLS answered "+OK Begin TLS negotiation"
  patched  "+OK" greeting; STLS answered "-ERR"
  nogreet  no greeting, answers STLS with "+OK" (must not be reported)
  echo     echoes every line back (must not be reported)
  always_ok "+OK" greeting and "+OK" for every command (must not be reported)
  other    answers with an unrelated greeting
"""
import os
import socket
import threading

MODE = os.environ.get("POP3_MODE", "patched")
PORT = int(os.environ.get("POP3_PORT", "110"))


def handle(c):
    try:
        c.settimeout(5)
        if MODE in ("vuln", "patched", "always_ok"):
            c.sendall(b"+OK POP3 server ready\r\n")
        elif MODE == "other":
            c.sendall(b"220 smtp.example.com ESMTP\r\n")
        f = c.makefile("rb")
        for line in f:
            cmd = line.strip().upper()
            if MODE == "echo":
                c.sendall(line)
            elif MODE == "always_ok":
                c.sendall(b"+OK\r\n")
            elif cmd == b"STLS":
                if MODE in ("vuln", "nogreet"):
                    c.sendall(b"+OK Begin TLS negotiation\r\n")
                elif MODE == "patched":
                    c.sendall(b"-ERR Unknown command\r\n")
            elif cmd == b"QUIT":
                c.sendall(b"+OK bye\r\n")
                return
            elif MODE in ("vuln", "patched"):
                c.sendall(b"-ERR Unknown command\r\n")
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
