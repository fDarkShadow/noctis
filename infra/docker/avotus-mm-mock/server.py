#!/usr/bin/env python3
"""Avotus CDR mm service mock — "INC /<file>" returns any file.

AVOTUS_MODE
  vuln     INC /etc/passwd returns the file
  patched  INC is refused with an error line
  echo     every INC returns the passwd file (the control must keep it clean)
"""
import os
import socket
import threading

MODE = os.environ.get("AVOTUS_MODE", "patched")
PORT = int(os.environ.get("AVOTUS_PORT", "1570"))
PASSWD = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


def handle(conn):
    try:
        conn.settimeout(10)
        line = b""
        while not line.endswith(b"\n"):
            c = conn.recv(1)
            if not c:
                return
            line += c
        cmd = line.decode(errors="replace").strip()
        if MODE == "echo" and cmd.startswith("INC "):
            conn.sendall(PASSWD)
        elif MODE == "vuln" and cmd == "INC /etc/passwd":
            conn.sendall(PASSWD)
        else:
            conn.sendall(b"ERROR: no such file\n")
    except OSError:
        pass
    finally:
        conn.close()


if __name__ == "__main__":
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
