#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("UNLA_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
PAGE = """<!DOCTYPE html>
<html lang="en"><head><title>MCP Gateway | Authorization Request</title></head><body>
<p class="description">This is an MCP Gateway with built-in OAuth2 authentication.</p>
<form method="post" action="/authorize">
  <input type="hidden" name="client_id" value="%s">
  <button type="submit">Approve</button>
</form></body></html>
"""



class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html", headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def route(self):
        from urllib.parse import urlsplit, parse_qs
        url = urlsplit(self.path)
        prefix = "/gateway" if VARIANT == "proxied" else ""
        if url.path != prefix + "/authorize":
            return self._send(404, "Not found")
        if not VULN:
            return self._send(302, headers={"Location": "/login"})
        client = parse_qs(url.query).get("client_id", [""])[0]
        self._send(200, PAGE % "".join(c for c in client if c.isalnum() or c == "-"))

    def do_GET(self): self.route()

    def do_POST(self):
        self.data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        self.route()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
