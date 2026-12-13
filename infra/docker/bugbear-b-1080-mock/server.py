#!/usr/bin/env python3
"""W32.Bugbear.B backdoor mock on TCP 1080 (no CVE). Raw TCP only.

BUGBEAR_B_MODE
  vuln      "p" -> 60 random bytes; any other byte -> silence (the backdoor ignores it).
  late      vuln, but the reply to "p" comes ~1.2 s late (late re-read).
  patched   another service: answers every input with "ERR unknown command" (the control byte is answered too).
  greeting  another service that greets on connect and answers "p" (greeting control stops the test).
  silent    accepts and never answers (no finding).
BUGBEAR_B_PORT  listening port (default 1080).
"""
import os
import random
import socket
import threading
import time

MODE = os.environ.get("BUGBEAR_B_MODE", "patched")
PORT = int(os.environ.get("BUGBEAR_B_PORT", "1080"))


def handle(conn):
    try:
        conn.settimeout(30)
        if MODE == "greeting":
            conn.sendall(b"220 service ready\r\n")
        while True:
            data = conn.recv(1024)
            if not data:
                return
            if MODE == "silent":
                continue
            if MODE == "patched":
                conn.sendall(b"ERR unknown command\r\n")
                continue
            if MODE == "greeting":
                conn.sendall(b"500 what?\r\n")
                continue
            if data[:1] != b"p":
                continue
            if MODE == "late":
                time.sleep(1.2)
            conn.sendall(bytes(random.randrange(256) for _ in range(60)))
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
