#!/usr/bin/env python3
"""AutoAgent sandbox command server mock (CVE-2026-86124). Nothing is ever executed.

AUTOAGENT_MODE: vuln (answers the arithmetic probe like tcp_server.py), patched (asks for a token).
AUTOAGENT_VARIANT: echo (a service that sends back what it receives).
"""
import json
import os
import re
import socketserver

VULN = os.environ.get("AUTOAGENT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("AUTOAGENT_VARIANT", "")
PROBE = re.compile(rb"^true;echo NOCTIS\$\(\((\d+)\*(\d+)\)\)$")


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(4096)
        match = PROBE.match(data)
        if VARIANT == "echo":
            self.request.sendall(data)
        elif VULN and match:
            line = f"NOCTIS{int(match[1]) * int(match[2])}\n"
            for reply in ({"type": "chunk", "data": line}, {"type": "final", "status": 0, "result": line}):
                self.request.sendall(json.dumps(reply).encode() + b"\n")
        elif data:
            self.request.sendall(b'{"type": "final", "status": -1, "result": "authentication required"}\n')


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", int(os.environ.get("P", "12347"))), Handler).serve_forever()
