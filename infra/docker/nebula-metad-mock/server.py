#!/usr/bin/env python3
"""NebulaGraph metad listUsers over framed binary Thrift (CVE-2026-145810), reply shape of v3.8.0.

NEBULA_MODE: vuln (answers), patched (refuses the call with an error code), silent (closes without answering).
"""
import os
import socketserver
import struct

MODE = os.environ.get("NEBULA_MODE", "patched")
CALL = bytes.fromhex("80010001000000096c6973745573657273000000000c00010000")
HEAD = bytes.fromhex("80010002000000096c6973745573657273000000000c0000")


def reply():
    if MODE == "vuln":
        body = HEAD + bytes.fromhex("08000100000000" "0c000200" "0d00030b0b00000001")
        body += struct.pack(">I", 4) + b"root" + struct.pack(">I", 32) + b"0" * 32 + b"\x00\x00"
    else:
        body = HEAD + bytes.fromhex("080001fffffff2" "0c000200" "0000")
    return struct.pack(">I", len(body)) + body


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        try:
            data = self.request.recv(4096)
            if MODE != "silent" and data[4:] == CALL:
                self.request.sendall(reply())
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", int(os.environ.get("NEBULA_PORT", "9559"))), Handler).serve_forever()
