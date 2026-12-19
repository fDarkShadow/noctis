#!/usr/bin/env python3
"""Spring Boot default error JSON mock (no CVE).

Any unknown path answers like the Spring Boot BasicErrorController: HTTP 404 with an
application/json body {"timestamp":...,"status":404,"error":"Not Found","path":"<request path>"}.
GET /error answers HTTP 500 with {"timestamp":...,"status":999,"error":"None"}.

SBEJ_MODE
  vuln     Spring Boot error JSON
  patched  plain HTML 404 page
  echo     404 JSON that always names the path /other (the path must be echoed)
  partial  Spring-shaped JSON served as text/html (wrong content type)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SBEJ_MODE", "patched")
TS = "2024-05-02T10:11:12.123+00:00"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "patched":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>", "text/html")
        ct = "text/html" if MODE == "partial" else "application/json"
        if MODE == "echo":
            path = "/other"
        if path == "/error" and MODE != "echo":
            return self._send(500, '{"timestamp":"%s","status":999,"error":"None"}' % TS, ct)
        self._send(
            404,
            '{"timestamp":"%s","status":404,"error":"Not Found","path":"%s"}' % (TS, path),
            ct,
        )


if __name__ == "__main__":
    serve(Handler, HTTPServer)
