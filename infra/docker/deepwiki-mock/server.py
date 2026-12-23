#!/usr/bin/env python3
# Mock of the DeepWiki-Open API POST /api/wiki_cache (CVE-2026-72567).
# DEEPWIKI_MODE: vuln (16f35a0: 422 naming the cache fields) | patched (route removed: 405) |
#   other (another FastAPI application with its own 422)
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve


class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _404(self):
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

MODE = os.environ.get("DEEPWIKI_MODE", "patched")
FIELDS = ["repo", "language", "wiki_structure", "generated_pages", "provider", "model"]


class Handler(Base):
    def _json(self, code, body):
        self._send(code, body, "application/json")

    def do_GET(self):
        self._json(404, '{"detail":"Not Found"}')

    def do_POST(self):
        self._body()
        if self.path != "/api/wiki_cache":
            return self._json(404, '{"detail":"Not Found"}')
        if MODE == "patched":
            return self._json(405, '{"detail":"Method Not Allowed"}')
        fields = FIELDS if MODE == "vuln" else ["name", "value"]
        self._json(422, '{"detail":[%s]}' % ",".join(
            '{"type":"missing","loc":["body","%s"],"msg":"Field required","input":{}}' % f for f in fields))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
