#!/usr/bin/env python3
"""Raw clamd mock on TCP 3310 (no HTTP).

CLAMD_MODE=vuln   -> SCAN <path>: system files answer "<path>: OK", others "<path>: No such file or directory. ERROR".
CLAMD_MODE=patched-> every command is refused ("SCAN: access denied").
CLAMD_ECHO=1      -> echoes the command back (not a clamd).
"""
import os
import socket
import threading

VULN = os.environ.get("CLAMD_MODE", "patched") == "vuln"
ECHO = os.environ.get("CLAMD_ECHO", "") == "1"
PORT = int(os.environ.get("CLAMD_PORT", "3310"))
FILES = {"/etc/passwd", "/windows/win.ini", "/boot.ini"}


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(1024).decode("latin-1").strip()
        if ECHO:
            c.sendall(data.encode())
        elif VULN and data.startswith("SCAN "):
            p = data[5:]
            if p in FILES and p == os.environ.get("CLAMD_FILE", "/etc/passwd"):
                c.sendall((p + ": OK\n").encode())
            else:
                c.sendall((p + ": No such file or directory. ERROR\n").encode())
        else:
            c.sendall(b"SCAN: access denied\n")
    except Exception:
        pass
    finally:
        c.close()


def main():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
