#!/usr/bin/env python3
"""Ident (RFC 1413) mock on TCP 113.

FAKEIDENT_MODE:
  vuln     - fake identd: every query gets a fresh random 32-hex user id
  patched  - ordinary identd: always the same user id ("nobody")
  silent   - ident disabled: reads the query, sends nothing
"""
import os, socket, threading, secrets
MODE = os.environ.get("FAKEIDENT_MODE", "patched")
PORT = int(os.environ.get("IDENT_PORT", "113"))


def handle(c):
    f = c.makefile("rb")
    try:
        c.settimeout(5)
        q = f.readline().strip().decode("latin1")
        parts = [p.strip() for p in q.split(",")]
        if len(parts) == 2 and all(p.isdigit() for p in parts) and MODE != "silent":
            user = secrets.token_hex(16) if MODE == "vuln" else "nobody"
            c.sendall(("%s, %s : USERID : UNIX : %s\r\n" % (parts[0], parts[1], user)).encode())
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
