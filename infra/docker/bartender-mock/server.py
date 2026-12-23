#!/usr/bin/env python3
"""NegotiateStream stand-in on TCP 7375. vuln: NTLM challenge; other: plain text; patched: closes."""
import os
import socketserver
import struct

MODE = os.environ.get("BT_MODE", "patched")


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(4096)
        if MODE == "vuln" and data[:3] == b"\x16\x01\x00" and b"NTLMSSP\x00\x01" in data:
            token = b"NTLMSSP\x00" + struct.pack("<I", 2) + b"\x00" * 44
            self.request.sendall(b"\x16\x01\x00" + struct.pack(">H", len(token)) + token)
        elif MODE == "other":
            self.request.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", 7375), Handler).serve_forever()
