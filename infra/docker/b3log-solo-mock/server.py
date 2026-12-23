#!/usr/bin/env python3
"""B3log Solo public article list; "patched" drops articleViewPwd as commit 46308431 does."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("SOLO_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length).decode(errors="replace")


    def do_GET(self):
        if self.path != "/articles" or VARIANT == "other":
            self._send(200, "<html><title>Blog</title></html>", "text/html")
            return
        article = {"articleTitle": "Hello", "articlePermalink": "/articles/2026/01/01/1.html"}
        if VULN:
            article["articleViewPwd"] = "noctis-mock"
        self._send(200, json.dumps({"code": 0, "rslts": {"pagination": {"paginationPageCount": 1},
                                                          "articles": [article]}}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
