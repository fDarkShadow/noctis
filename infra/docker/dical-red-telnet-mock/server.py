#!/usr/bin/env python3
"""Swissphone DiCal-RED Telnet mock (CVE-2024-36445).

DICAL_MODE:
  vuln     root shell prompt on connect, "id" answers uid=0
  patched  login prompt
  other    a root shell of another device (nothing may be sent to it)
DICAL_SLOW=1: the prompt follows the Telnet negotiation after ~1 s.
"""
import os
import socket
import threading
import time

MODE = os.environ.get("DICAL_MODE", "patched")
SLOW = os.environ.get("DICAL_SLOW", "0") == "1"
PORT = int(os.environ.get("TELNET_PORT", "23"))
NEGOTIATION = bytes([0xFF, 0xFD, 0x01, 0xFF, 0xFD, 0x1F, 0xFF, 0xFB, 0x01, 0xFF, 0xFB, 0x03])
PROMPTS = {
    "vuln": b"root@DiCal-RED:~# ",
    "patched": b"\r\nDiCal-RED login: ",
    "other": b"root@OtherBox:~# ",
}


def handle(conn):
    try:
        conn.sendall(NEGOTIATION)
        if SLOW:
            time.sleep(1.0)
        conn.sendall(PROMPTS[MODE])
        conn.settimeout(15)
        while True:
            data = conn.recv(1024)
            if not data:
                break
            if MODE != "patched" and b"id" in data:
                conn.sendall(b"id\r\nuid=0(root) gid=0(root) groups=0(root)\r\n" + PROMPTS[MODE])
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
