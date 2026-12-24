#!/usr/bin/env python3
"""AI Engine REST index mock. Modes: vuln (No-Auth URL routes listed), patched (hidden), otherplugin (token-like MCP route without the mwai namespace)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("AI_ENGINE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path not in ("/?rest_route=/", "/wp-json/"):
            return self._send(404, "Not found")
        ns = ['"wp/v2"', '"mcp\\/v1"'] if MODE == "otherplugin" else ['"wp/v2"', '"mwai\\/v1"', '"mcp\\/v1"']
        routes = ['"\\/mcp\\/v1\\/sse":{}', '"\\/mcp\\/v1\\/messages":{}']
        if MODE in ("vuln", "otherplugin"):
            routes.append('"\\/mcp\\/v1\\/mocktoken0123456789\\/sse":{}')
        body = '{"namespaces":[%s],"routes":{%s}}' % (",".join(ns), ",".join(routes))
        self._send(200, body, "application/json; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
