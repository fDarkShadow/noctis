#!/usr/bin/env python3
import os, re, ssl, threading, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("CISCO_ISE_MODE", "patched") == "vuln"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/admin/login.jsp":
            self._send(200, "<html><title>Cisco Identity Services Engine</title></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        if self.path == "/deployment-rpc/enableStrongSwanTunnel":
            if not VULN_MODE:
                self._send(403, "Forbidden")
                return
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length)
            # Serialized String[]: the first element is the injected command.
            head = bytes.fromhex("aced0005757200135b4c6a6176612e6c616e672e537472696e673badd256e7e91d7b4702000078700000000274")
            if body.startswith(head):
                n = int.from_bytes(body[len(head):len(head) + 2], "big")
                cmd = body[len(head) + 2:len(head) + 2 + n].decode("utf-8", errors="replace")
                m = re.fullmatch(r"x;curl\$\{IFS\}(https?://\S+)", cmd)
                if m:
                    try:
                        urllib.request.urlopen(m.group(1), timeout=5)
                    except Exception:
                        pass
            self._send(200, "{}", "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
