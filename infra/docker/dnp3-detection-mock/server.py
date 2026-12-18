#!/usr/bin/env python3
"""DNP3 outstation detection mock on TCP 20000 (no CVE).

DNP3_MODE:
  vuln     answers a request-link-status frame for destination 3 with a link status frame (function 11)
  patched  accepts the connection and closes it without a reply
  echo     honeypot: sends the request back unchanged
  partial  answers with a non-DNP3 text
DNP3_PORT: TCP port, default 20000.
"""
import os
import socketserver

MODE = os.environ.get("DNP3_MODE", "patched")
PORT = int(os.environ.get("DNP3_PORT", "20000"))
OUTSTATION = 3


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(8192)
        if MODE == "echo":
            self.request.sendall(data)
        elif MODE == "partial":
            self.request.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
        elif MODE == "vuln":
            for i in range(0, len(data) - 9, 10):
                f = data[i:i + 10]
                if f[:2] == b"\x05\x64" and f[3] == 0xC9 and f[4] == OUTSTATION:
                    # start, len 5, control 0x0b (link status), dest/src swapped, CRC not computed by the mock
                    self.request.sendall(b"\x05\x64\x05\x0b" + f[6:8] + f[4:6] + b"\x00\x00")
                    return


if __name__ == "__main__":
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    socketserver.ThreadingTCPServer(("0.0.0.0", PORT), Handler).serve_forever()
