#!/usr/bin/env python3
"""Korgo worm backdoor mock (no CVE): TCP 3067 and TCP 113 both accept connections. Raw TCP only.

KORGO_MODE
  vuln       3067 and 113 both open.
  patched    only 3067 open (another service on that port; nothing on 113).
KORGO_PORT   listener for the 3067 role (default 3067)
KORGO_IDENT  listener for the 113 role (default 113)
"""
import os
import socket
import threading

MODE = os.environ.get("KORGO_MODE", "patched")
PORT = int(os.environ.get("KORGO_PORT", "3067"))
IDENT = int(os.environ.get("KORGO_IDENT", "113"))


def listen(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)
    while True:
        c, _ = s.accept()
        c.close()


if __name__ == "__main__":
    if MODE == "vuln":
        threading.Thread(target=listen, args=(IDENT,), daemon=True).start()
    listen(PORT)
