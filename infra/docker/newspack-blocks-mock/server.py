#!/usr/bin/env python3
"""WordPress Newspack Blocks authors REST route mock (CVE-2024-37115).

NEWSPACK_MODE
  vuln      3.0.8: the authors route answers anyone with the author records
  patched   3.0.9: 401 rest_forbidden
  other     another application answering 200 JSON on every path
NEWSPACK_PREFIX    sub-directory of the WordPress install
NEWSPACK_PLAIN     "1": no pretty permalinks, only /?rest_route= answers
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("NEWSPACK_MODE", "patched")
PREFIX = os.environ.get("NEWSPACK_PREFIX", "")
PLAIN = os.environ.get("NEWSPACK_PLAIN", "") == "1"
ROUTE = "/newspack-blocks/v1/authors"
AUTHORS = '[{"id":1,"registered":"2024-01-01 00:00:00","is_guest":false,"slug":"editor"}]'
FORBIDDEN = '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, '[{"id":1,"title":"item"}]')
        url = urlsplit(self.path)
        hit = not PLAIN and url.path == PREFIX + "/wp-json" + ROUTE
        hit = hit or (url.path == PREFIX + "/" and parse_qs(url.query).get("rest_route") == [ROUTE])
        if hit:
            return self._send(200, AUTHORS) if MODE == "vuln" else self._send(401, FORBIDDEN)
        self._send(404, "Not found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
