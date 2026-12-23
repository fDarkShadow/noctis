#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve
import json

# vuln: nuxt 4.5.0 (hash error whatever the size); patched: 4.5.1 (413 over 64 KiB);
# old: component lookup error; no_islands: no island handler; proxy_limit: vuln behind a 64 KiB proxy.
MODE = os.environ.get("NUXT_ISLAND_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def _error(self, code, message):
        self._send(code, json.dumps({"error": True, "statusCode": code, "statusMessage": message,
                                     "message": message}), "application/json")

    def do_POST(self):
        size = len(self._body())
        if MODE == "no_islands" or not self.path.startswith("/__nuxt_island/"):
            return self._error(404, "Page not found: " + self.path)
        if size > 65536 and MODE == "proxy_limit":
            return self._send(413, "<h1>413 Request Entity Too Large</h1>", "text/html")
        if size > 65536 and MODE == "patched":
            return self._error(413, "Island request body too large")
        if MODE == "old":
            return self._error(404, "Island component not found: noctisprobe")
        self._error(400, "Invalid island request hash")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
