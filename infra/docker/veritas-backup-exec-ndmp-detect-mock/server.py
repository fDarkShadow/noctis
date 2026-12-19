#!/usr/bin/env python3
"""Veritas Backup Exec Remote Agent NDMP (TCP 10000) mock (no CVE).

VBE_MODE:
  vuln      NDMP_NOTIFY_CONNECTED greeting, then a CONFIG_GET_HOST_INFO reply naming VERITAS
  slow      like vuln, the host-info reply is 6.5 s late (after the 5 s read timeout)
  patched   accepts the connection and sends nothing
  other     valid NDMP greeting, host-info reply of another vendor (no VERITAS): must not be reported
  echo      sends the received bytes back, no greeting (must not be reported)
"""
import os
import socket
import struct
import threading
import time

MODE = os.environ.get("VBE_MODE", "patched")
PORT = int(os.environ.get("VBE_PORT", "10000"))


def frame(seq, mtype, code, payload=b""):
    body = struct.pack(">IIIIII", seq, 1700000000, mtype, code, 0 if mtype == 0 else 1, 0) + payload
    return struct.pack(">I", 0x80000000 | len(body)) + body


def host_info(vendor):
    def s(x):
        x = x.encode()
        return struct.pack(">I", len(x)) + x + b"\x00" * (-len(x) % 4)
    return s("backup-host") + s("Windows") + s("Server 2008") + s(vendor)


def handle(c):
    try:
        c.settimeout(5)
        if MODE == "echo":
            d = c.recv(512)
            if d:
                c.sendall(d)
            return
        if MODE == "patched":
            c.recv(512)
            return
        c.sendall(frame(1, 0, 0x502))
        d = c.recv(512)
        if len(d) >= 28 and struct.unpack(">I", d[16:20])[0] == 0x108:
            if MODE == "slow":
                time.sleep(6.5)
            vendor = "VERITAS Software, Backup Exec Remote Agent" if MODE in ("vuln", "slow") else "Example Storage Filer"
            c.sendall(frame(1, 1, 0x108, host_info(vendor)))
        time.sleep(0.5)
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
