#!/usr/bin/env python3
"""Java Debug Wire Protocol (JDWP, TCP 8000) mock.

JDWP_MODE:
  vuln     reads 14 bytes; when they are "JDWP-Handshake" sends them back, else closes (like a JVM debug agent)
  patched  accepts the connection and closes it
  echo     generic echo server: sends back everything it receives (must not be reported)
"""
import os
import socket
import threading

MODE = os.environ.get("JDWP_MODE", "patched")
PORT = int(os.environ.get("JDWP_PORT", "8000"))
HS = b"JDWP-Handshake"


def handle(c):
    try:
        c.settimeout(3)
        if MODE == "vuln":
            data = b""
            while len(data) < len(HS):
                chunk = c.recv(64)
                if not chunk:
                    break
                data += chunk
            if data[: len(HS)] == HS:
                c.sendall(HS)
                c.recv(64)
        elif MODE == "echo":
            while True:
                chunk = c.recv(1024)
                if not chunk:
                    break
                c.sendall(chunk)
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
