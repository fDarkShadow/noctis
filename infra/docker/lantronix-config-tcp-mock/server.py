#!/usr/bin/env python3
"""Lantronix remote configuration protocol (TCP 30718) mock.

LANTRONIX_CFG_MODE:
  vuln     / 00 00 00 F8 -> 124-byte 00 00 00 F9 reply (password set), 00 00 00 F6 -> 30-byte query reply
  nopass   / same, with the password field zeroed (Enhanced Password)
  patched  / accepts the connection, never replies
  other    / answers every frame with "NO"
  short    / F9 header but only 20 bytes
  badhdr   / 124 bytes, wrong header
"""
import os
import socketserver

MODE = os.environ.get("LANTRONIX_CFG_MODE", "patched")
PORT = int(os.environ.get("LANTRONIX_CFG_PORT", "30718"))


def getconf(first=b"\x00\x00\x00\xf9", pw=b"setp"):
    d = bytearray(124)
    d[0:4] = first
    d[4:8] = bytes([192, 168, 1, 50])
    d[10] = 0x18
    d[12:16] = pw
    d[16:20] = bytes([192, 168, 1, 1])
    return bytes(d)


QUERY = b"\x00\x00\x00\xf7" + b"\x00" * 4 + b"UDS1" + b"\x00" * 12 + bytes.fromhex("00204a0b0c0d")  # 30 bytes: type at 8-11, MAC at 24-29


class H(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(64)
            if not data:
                return
            if MODE == "other":
                self.request.sendall(b"NO")
            elif MODE in ("vuln", "nopass", "short", "badhdr"):
                if data[:4] == b"\x00\x00\x00\xf8":
                    if MODE == "short":
                        self.request.sendall(getconf()[:20])
                    elif MODE == "badhdr":
                        self.request.sendall(getconf(b"\x00\x00\x00\x00"))
                    else:
                        self.request.sendall(getconf(pw=b"\x00" * 4 if MODE == "nopass" else b"setp"))
                elif data[:4] == b"\x00\x00\x00\xf6":
                    self.request.sendall(QUERY)


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    S(("0.0.0.0", PORT), H).serve_forever()
