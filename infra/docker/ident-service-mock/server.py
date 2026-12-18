#!/usr/bin/env python3
"""Minimal ident (RFC 1413) mock on TCP 113.

IDENT_MODE:
  vuln     - answers "<sport>, <cport>" with "<sport> , <cport> : USERID : UNIX : nobody"
  patched  - ident disabled: reads the query, sends nothing
  echo     - answers every query with a fixed "ERROR" text that does not echo the ports (must not be reported)
"""
import os, socket, threading
MODE = os.environ.get("IDENT_MODE", "patched")
PORT = int(os.environ.get("IDENT_PORT", "113"))


def handle(c):
    f = c.makefile("rb")
    try:
        c.settimeout(5)
        q = f.readline().strip().decode("latin1")
        parts = [p.strip() for p in q.split(",")]
        if MODE == "vuln" and len(parts) == 2 and all(p.isdigit() for p in parts):
            c.sendall(("%s , %s : USERID : UNIX : nobody\r\n" % (parts[0], parts[1])).encode())
        elif MODE == "echo":
            c.sendall(b"ERROR something went wrong\r\n")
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
