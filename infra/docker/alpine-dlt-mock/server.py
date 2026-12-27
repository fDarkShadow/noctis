#!/usr/bin/env python3
"""DLT daemon on TCP 3490. DLT_MODE: vuln answers control requests (little-endian daemon), vuln_be is big-endian
with log traffic first, vuln_backlog sends 1 MiB of buffered logs first, patched (authenticating proxy) accepts and stays silent, echo sends the request back."""
import os
import socketserver
import struct

MODE = os.environ.get("DLT_MODE", "patched")
VERSION = b"DLT Package Version: 2.18.10 STABLE, Package Revision: v2.18.11\n\x00"


def message(payload, msin, apid, ctid, big):
    ext = struct.pack(">BB", msin, 1) + apid + ctid
    htyp = 0x21 | (0x02 if big else 0)
    return struct.pack(">BBH", htyp, 0, 4 + len(ext) + len(payload)) + ext + payload


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        big = MODE == "vuln_be"
        if big:
            self.request.sendall(message(b"x" * 400, 0x41, b"APP\x00", b"CTX\x00", True))
        if MODE == "vuln_backlog":
            self.request.sendall(message(b"x" * 1000, 0x41, b"APP\x00", b"CTX\x00", False) * 1024)
        while True:
            data = self.request.recv(4096)
            if not data:
                return
            if MODE == "echo":
                self.request.sendall(data)
            elif MODE in ("vuln", "vuln_be", "vuln_backlog") and data[-4:] == b"\x13\x00\x00\x00":
                order = ">" if big else "<"
                payload = struct.pack(order + "IBI", 0x13, 0, len(VERSION)) + VERSION
                self.request.sendall(message(payload, 0x26, b"DA1\x00", b"DC1\x00", big))


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", int(os.environ.get("DLT_PORT", "3490"))), Handler).serve_forever()
