#!/usr/bin/env python3
"""Minimal CVS pserver mock on TCP 2401.

CVS_MODE:
  vuln     - rejects a bad auth start like cvs: "cvs [pserver aborted]: bad auth protocol start: <line>"
  patched  - pserver not running behind the port: reads the request, sends nothing
  echo     - a service that mentions cvs in a banner but is not the pserver refusal (must not be reported)
"""
import os, socket, threading
MODE = os.environ.get("CVS_MODE", "patched")
PORT = int(os.environ.get("CVS_PORT", "2401"))


def handle(c):
    f = c.makefile("rb")
    try:
        c.settimeout(5)
        line = f.readline().rstrip(b"\r\n").decode("latin1")
        if MODE == "vuln":
            if line != "BEGIN AUTH REQUEST":
                c.sendall(("cvs [pserver aborted]: bad auth protocol start: %s\n" % line).encode())
        elif MODE == "echo":
            c.sendall(b"Welcome to the cvs mirror list server\r\n")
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
