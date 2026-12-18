#!/usr/bin/env python3
"""Minimal adbd mock on TCP 5555 (answers the CNXN connect message only).

ADB_MODE:
  open     - no authentication: answers CNXN with its own CNXN and the ro.product.* banner
  auth     - answers CNXN with AUTH (type 1, TOKEN) and a 20-byte token
  patched  - adbd not reachable behind the port: reads the message, sends nothing
  echo     - echoes the received message (a CNXN header with no product banner): must not be reported
"""
import os, socket, struct, threading
MODE = os.environ.get("ADB_MODE", "patched")
PORT = int(os.environ.get("ADB_PORT", "5555"))


def msg(cmd, a0, a1, data):
    c = struct.unpack("<I", cmd)[0]
    return struct.pack("<6I", c, a0, a1, len(data), sum(data) & 0xFFFFFFFF, c ^ 0xFFFFFFFF) + data


def handle(c):
    try:
        c.settimeout(5)
        req = b""
        while len(req) < 31:
            d = c.recv(31 - len(req))
            if not d:
                break
            req += d
        if not req.startswith(b"CNXN"):
            return
        if MODE == "open":
            banner = b"device::ro.product.name=noctis;ro.product.model=NoctisMock;ro.product.device=mock;features=cmd,shell_v2\x00"
            c.sendall(msg(b"CNXN", 0x01000000, 0x1000, banner))
        elif MODE == "auth":
            c.sendall(msg(b"AUTH", 1, 0, bytes(range(20))))
        elif MODE == "echo":
            c.sendall(req)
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
