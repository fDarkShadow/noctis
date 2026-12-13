#!/usr/bin/env python3
"""DameWare Mini Remote Control agent mock (TCP 6129).

DAMEWARE_MODE:
  vuln     greeting 30 11 ..., then a handshake reply (28 = 0, 36 = 1) is answered with 10 27, the
           Windows XP code at bytes 16-17 and the service pack text from byte 24
  patched  the agent does not greet (the connection is closed)
"""
import os
import socketserver

MODE = os.environ.get("DAMEWARE_MODE", "patched")
PORT = int(os.environ.get("DAMEWARE_PORT", "6129"))
GREETING = bytes([0x30, 0x11]) + bytes(range(2, 64))


def reply():
    r = bytearray(64)
    r[0], r[1] = 0x10, 0x27
    r[16], r[17] = 0x28, 0x0A
    sp = b"Service Pack 3\x00"
    r[24:24 + len(sp)] = sp
    return bytes(r)


class H(socketserver.BaseRequestHandler):
    def handle(self):
        if MODE != "vuln":
            return
        self.request.sendall(GREETING)
        try:
            data = self.request.recv(4096)
        except OSError:
            return
        if len(data) >= 37 and data[0:2] == b"\x30\x11" and data[28] == 0 and data[36] == 1:
            self.request.sendall(reply())


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


if __name__ == "__main__":
    with S(("0.0.0.0", PORT), H) as s:
        s.serve_forever()
