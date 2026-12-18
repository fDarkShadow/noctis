#!/usr/bin/env python3
"""Arkoon security appliance mock: SSH (SSF) on 822, Manager on 1750, Monitoring on 1751.

ARKOON_MODE
  vuln     SSF banner on 822, 1750 and 1751 open
  patched  OpenSSH banner on 822, 1750 and 1751 open (a different product)
  partial  SSF banner on 822 but nothing on 1751
"""
import os
import socket
import threading

MODE = os.environ.get("ARKOON_MODE", "patched")
BANNER = b"SSH-1.99-SSF\r\n" if MODE in ("vuln", "partial") else b"SSH-2.0-OpenSSH_9.6\r\n"


def serve(port, banner=None):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)
    while True:
        c, _ = s.accept()
        try:
            if banner:
                c.sendall(banner)
        finally:
            c.close()


if __name__ == "__main__":
    threading.Thread(target=serve, args=(1750,), daemon=True).start()
    if MODE != "partial":
        threading.Thread(target=serve, args=(1751,), daemon=True).start()
    serve(822, BANNER)
