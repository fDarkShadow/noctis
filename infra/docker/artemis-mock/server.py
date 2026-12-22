#!/usr/bin/env python3
"""Apache Artemis Core protocol mock (TCP 61616), CVE-2026-27446.

Frames are u32 length | u8 type | u64 channel | body. A Ping (type 10) is sent
back; a federation downstream connect (type -16, channel 4) is accepted
silently (vuln) or closes the connection (patched, and old brokers that do not
know the type); any other type closes it. ARTEMIS_MODE=echo returns every frame
(echo server, must not be reported). Nothing is deployed or connected.
"""
import os
import socketserver
import struct

MODE = os.environ.get("ARTEMIS_MODE", "patched")
PORT = int(os.environ.get("ARTEMIS_PORT", "61616"))


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        while True:
            head = self.rfile.read(4)
            if len(head) < 4:
                return
            size = struct.unpack(">I", head)[0]
            if not 9 <= size <= 65536:
                return
            frame = self.rfile.read(size)
            if len(frame) < size:
                return
            kind = frame[0]
            if MODE == "echo" or kind == 10:
                self.wfile.write(head + frame)
                self.wfile.flush()
            elif not (kind == 0xF0 and MODE == "vuln"):
                return


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
