#!/usr/bin/env python3
"""AFP (netatalk) DSIGetStatus mock on TCP 548.

AFP_MODE:
  vuln     answers a DSIGetStatus with a DSI reply carrying FPGetSrvrInfo
  patched  accepts the connection and closes it without a reply
  echo     honeypot: sends the request back unchanged
AFP_PORT: TCP port, default 548.
"""
import os
import socketserver
import struct

MODE = os.environ.get("AFP_MODE", "patched")
PORT = int(os.environ.get("AFP_PORT", "548"))


def pstr(s):
    return bytes([len(s)]) + s


def srvinfo():
    name = b"noctis-afp"
    machine = pstr(b"Netatalk3.1.12")
    versions = bytes([2]) + pstr(b"AFP3.3") + pstr(b"AFP3.2")
    uams = bytes([1]) + pstr(b"DHX2")
    base = 10 + 1 + len(name)
    off_m = base
    off_v = off_m + len(machine)
    off_u = off_v + len(versions)
    off_i = off_u + len(uams)
    return struct.pack(">HHHHH", off_m, off_v, off_u, off_i, 0x0001) + pstr(name) + machine + versions + uams


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(4096)
        if MODE == "echo":
            self.request.sendall(data)
        elif MODE == "vuln" and len(data) >= 16 and data[1] == 3:
            body = srvinfo()
            hdr = bytes([1, 3]) + data[2:4] + struct.pack(">III", 0, len(body), 0)
            self.request.sendall(hdr + body)


if __name__ == "__main__":
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    socketserver.ThreadingTCPServer(("0.0.0.0", PORT), Handler).serve_forever()
