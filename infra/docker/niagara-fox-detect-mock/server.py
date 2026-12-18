#!/usr/bin/env python3
"""Niagara Fox (TCP 1911) mock.

FOX_MODE:
  vuln     / answers the fox hello with a "fox a 0" reply carrying host and app properties
  patched  / accepts the connection and closes it without a reply
  echo     / echoes the request back (a reflector must not be reported)
  other    / answers with an unrelated text reply
"""
import os
import socket
import threading

MODE = os.environ.get("FOX_MODE", "patched")
PORT = int(os.environ.get("FOX_PORT", "1911"))

REPLY = (b"fox a 0 -1 fox hello\n{\nfox.version=s:1.0.1\nid=i:1\nhostName=s:NOCTIS-JACE\n"
         b"hostAddress=s:192.0.2.10\napp.name=s:Workbench\napp.version=s:3.8.311\n"
         b"vm.name=s:Java HotSpot(TM) Embedded Client VM\nvm.version=s:25.0-b70\nos.name=s:qnx\n};;\n")


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(512)
        if not data.startswith(b"fox a 1 -1 fox hello"):
            return
        if MODE == "vuln":
            c.sendall(REPLY)
        elif MODE == "echo":
            c.sendall(data)
        elif MODE == "other":
            c.sendall(b"ERROR: unknown command\n")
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
