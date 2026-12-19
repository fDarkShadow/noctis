#!/usr/bin/env python3
"""PPTP control channel (TCP 1723) mock.

PPTP_MODE:
  vuln     answers a Start-Control-Connection-Request with a 156-byte Start-Control-Connection-Reply
  patched  accepts the connection and closes it without a reply
  other    answers with an unrelated 156-byte binary reply (no PPTP cookie)
  badtype  PPTP cookie but message type 1 (a request echoed back), not a Reply
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("PPTP_MODE", "patched")
PORT = int(os.environ.get("PPTP_PORT", "1723"))


def reply(msgtype=2):
    head = struct.pack(">HHIHH", 156, 1, 0x1A2B3C4D, msgtype, 0)
    body = struct.pack(">HBBIIHH", 0x0100, 1, 0, 1, 1, 1, 0x0870)
    return head + body + b"noctis-lns".ljust(64, b"\0") + b"Noctis Test".ljust(64, b"\0")


def handle(c):
    try:
        c.settimeout(5)
        data = b""
        while len(data) < 156:
            chunk = c.recv(256)
            if not chunk:
                break
            data += chunk
        if MODE == "vuln" and len(data) >= 156 and data[4:8] == b"\x1a\x2b\x3c\x4d":
            c.sendall(reply(2))
        elif MODE == "badtype" and len(data) >= 156:
            c.sendall(reply(1))
        elif MODE == "other" and data:
            c.sendall(b"\x00\x9c\x00\x07" + b"\x41" * 152)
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
