#!/usr/bin/env python3
"""Laravel /api/user behind a token guard. Modes: vuln, patched, broken (500 on any nested array), open (no auth), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("LARAVEL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        keys = [k for k, _ in parse_qsl(url.query)]
        if MODE == "other" or url.path != "/api/user":
            return self._send(404, '{"message":"Not Found"}', "application/json")
        if MODE == "open":
            return self._send(200, "[]", "application/json")
        nested = [k for k in keys if "][" in k]
        if nested and (MODE == "broken" or (MODE == "vuln" and nested[0].startswith("api_token["))):
            return self._send(500, '{"message":"Server Error"}', "application/json")
        return self._send(401, '{"message":"Unauthenticated."}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
