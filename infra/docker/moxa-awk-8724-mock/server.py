#!/usr/bin/env python3
"""Moxa AWK serviceAgent mock — TCP 5801 (CVE-2016-8724).

The real service answers a 46-byte query frame with a binary-framed block that
contains the text "System info". Frame header here: 00 01 00 02 | length | text.

MOXA_AWK_MODE:
  vuln     the query frame (and only that frame) is answered with the system info block
  patched  fixed firmware: the query is answered with an error frame (no marker)
  always   honeypot: any input draws the system info block (must stay clean: control frame)
  echo     sends every frame back unchanged (must stay clean)
  silent   accepts the connection and never answers
"""
import os
import socketserver
import threading

MODE = os.environ.get("MOXA_AWK_MODE", "vuln")
PORT = int(os.environ.get("MOXA_AWK_PORT", "5801"))

QUERY = bytes.fromhex(
    "000100010000000a000000000000000000000000000c29d3e026"
    "0090e85723070000000500020006001800000000"
)
INFO = (b"System info\0Model:AWK-3131A\0Firmware:1.1\0"
        b"Serial:MOXA0012345\0MAC:00:90:e8:57:23:07\0")


def frame(body):
    return bytes([0, 1, 0, 2]) + len(body).to_bytes(2, "big") + body


class H(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        try:
            while True:
                data = self.request.recv(4096)
                if not data:
                    return
                if MODE == "silent":
                    continue
                if MODE == "echo":
                    out = data
                elif MODE == "always" or (MODE == "vuln" and data == QUERY):
                    out = frame(INFO)
                else:
                    out = frame(b"Error\0")
                self.request.sendall(out)
        except OSError:
            return


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    S(("0.0.0.0", PORT), H).serve_forever()
