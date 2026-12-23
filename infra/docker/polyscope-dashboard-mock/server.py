#!/usr/bin/env python3
# Universal Robots Dashboard Server (TCP 29999). vuln announces 5.24.0, patched 5.25.2.
# MOCK_VARIANT=other: another line protocol; "polyscopex": a release outside PolyScope 5.
import os
import socketserver

VULN = os.environ.get("POLYSCOPE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
VERSION = "URSoftware 5.24.0.1219432 (Oct 10 2025)" if VULN else "URSoftware 5.25.2.130406 (Apr 22 2026)"
if VARIANT == "polyscopex":
    VERSION = "URSoftware 10.7.0.1 (Jan 01 2026)"
GREETING = "220 other service ready" if VARIANT == "other" else "Connected: Universal Robots Dashboard Server"


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write((GREETING + "\n").encode())
        for line in self.rfile:
            command = line.decode(errors="replace").strip()
            if command.lower() == "polyscopeversion":
                reply = VERSION
            else:
                reply = "could not understand: '%s'" % command
            self.wfile.write((reply + "\n").encode())


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", 29999), Handler).serve_forever()
