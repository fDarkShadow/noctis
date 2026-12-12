#!/usr/bin/env python3
"""Linksys/Netgear scfgmgr (TCP 32764) mock.

SCFG_MODE: vuln (magic requests get a magic header + config dump) | patched (accepts and closes) |
echo (honeypot: echoes whatever it receives)
"""
import os
import socket
import threading

MODE = os.environ.get("SCFG_MODE", "patched")
PORT = int(os.environ.get("SCFG_PORT", "32764"))
CONFIG = b"http_username=admin\x00http_password=NOCTISsecret\x00lan_ipaddr=192.168.1.1\x00"


def handle(c):
    try:
        c.settimeout(3)
        req = c.recv(64)
        if MODE == "echo":
            c.sendall(req)
        elif MODE == "vuln":
            if req[:4] == b"MMcS":
                c.sendall(b"MMcS" + (1).to_bytes(4, "big") + len(CONFIG).to_bytes(4, "big") + CONFIG)
            elif req[:4] == b"ScMM":
                c.sendall(b"ScMM" + (1).to_bytes(4, "little") + len(CONFIG).to_bytes(4, "little") + CONFIG)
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
