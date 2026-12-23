#!/usr/bin/env python3
"""Next-Cart migration REST endpoint (CVE-2026-76009). Modes: vuln, patched, anytoken."""
import base64
from urllib.parse import parse_qs
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NEXTCART_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if self.path != "/?rest_route=/next_cart/v1/migration":
            return self._send(404, '{"code":"rest_no_route"}')
        token = form.get("token", [""])[0]
        ok = MODE == "anytoken" or (MODE == "vuln" and token == "__token__")
        msg = "Action not found" if ok else "Invalid secret token"
        reply = f'a:3:{{s:6:"result";s:5:"error";s:3:"msg";s:{len(msg)}:"{msg}";s:4:"data";N;}}'
        self._send(200, "\n" + base64.b64encode(reply.encode()).decode(), "text/plain")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
