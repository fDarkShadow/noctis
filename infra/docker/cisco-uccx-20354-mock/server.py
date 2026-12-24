#!/usr/bin/env python3
"""Cisco Unified CCX mock (CVE-2025-20354): Finesse SystemInfo and the Java RMI port 6999.

UCCX_MODE:
  vuln     UCCX, port 6999 answers the RMI greeting
  patched  UCCX, port 6999 private (nothing listens)
  ucce     Unified CCE with an RMI port (must stay clean)
"""
import os
import socketserver
import struct
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("UCCX_MODE", "patched")
DEPLOYMENT = "UCCE" if MODE == "ucce" else "UCCX"
INFO = ("<SystemInfo><currentTimestamp>2025-11-05T00:00:00Z</currentTimestamp>"
        f"<deploymentType>{DEPLOYMENT}</deploymentType><status>IN_SERVICE</status></SystemInfo>")


class Rmi(socketserver.BaseRequestHandler):
    def handle(self):
        if self.request.recv(7).startswith(b"JRMI"):
            host = self.client_address[0].encode()
            # ProtocolAck: client host (UTF) and port (int)
            self.request.sendall(b"\x4e" + struct.pack(">H", len(host)) + host
                                 + struct.pack(">I", self.client_address[1]))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/finesse/api/SystemInfo":
            return self._send(200, INFO)
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    if MODE != "patched":
        socketserver.ThreadingTCPServer.allow_reuse_address = True
        rmi = socketserver.ThreadingTCPServer(("0.0.0.0", 6999), Rmi)
        threading.Thread(target=rmi.serve_forever, daemon=True).start()
    serve(Handler, HTTPServer)
