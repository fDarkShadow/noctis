#!/usr/bin/env python3
"""ossec-authd (TCP 1515) mock.

AUTHD_MODE:
  vuln     / enrols the agent: replies "OSSEC K:'<id> <name> any <key>'"
  patched  / password-protected: replies "ERROR: Invalid request for new agent"
  echo     / echoes the request back (a reflector must not be reported)
  error    / replies "ERROR: Unable to add agent." (the second reported form)
"""
import os
import socket
import threading

MODE = os.environ.get("AUTHD_MODE", "patched")
PORT = int(os.environ.get("AUTHD_PORT", "1515"))


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(512)
        if not data.startswith(b"OSSEC A:'"):
            return
        name = data[9:].split(b"'")[0].decode(errors="replace")
        if MODE == "vuln":
            c.sendall(("OSSEC K:'001 %s any 0123456789abcdef0123456789abcdef'\n" % name).encode())
        elif MODE == "error":
            c.sendall(b"ERROR: Unable to add agent.\n")
        elif MODE == "echo":
            c.sendall(data)
        else:
            c.sendall(b"ERROR: Invalid request for new agent\n")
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
