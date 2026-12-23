#!/usr/bin/env python3
"""Redis as published by the HeadlessX compose stack (CVE-2026-156301).

HX_MODE:    vuln (no password) | patched (requirepass)
HX_VARIANT: "" | other (open Redis without the HeadlessX queue) | catchall (":1" to everything)
"""
import os
import socketserver

VULN = os.environ.get("HX_MODE", "patched") == "vuln"
OTHER = os.environ.get("HX_VARIANT", "") == "other"
CATCHALL = os.environ.get("HX_VARIANT", "") == "catchall"


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            words = line.decode(errors="replace").split()
            if not words:
                continue
            if CATCHALL:
                self.wfile.write(b":1\r\n")
            elif not VULN:
                self.wfile.write(b"-NOAUTH Authentication required.\r\n")
            elif words[0].upper() == "EXISTS":
                keys = () if OTHER else ("bull:headlessx-jobs:meta", "bull:headlessx-jobs:stalled-check")
                self.wfile.write(b":%d\r\n" % sum(k in keys for k in words[1:]))
            else:
                self.wfile.write(b"-ERR unknown command\r\n")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", int(os.environ.get("REDIS_PORT", "6379"))), Handler).serve_forever()
