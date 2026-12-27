#!/usr/bin/env python3
"""WordPress pages and admin-ajax replies for lot 5324.

HPV_PAGES is a JSON object {"/path": {"body": "...", "status": 200, "ct": "text/html", "headers": {...}}}.
A "/path#action" key answers a POST whose form field "action" has that value; a plain path answers GET and
POST. A key with a query string answers that exact request; a key ending in "*" answers every path with
that prefix. Any other request gets 404.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PAGES = json.loads(os.environ.get("HPV_PAGES", "{}"))


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def do_GET(self, action=None):
        page = PAGES.get(f"{self.path}#{action}") or PAGES.get(self.path) or PAGES.get(urlsplit(self.path).path)
        if page is None:
            prefixes = [k for k in PAGES if k.endswith("*") and self.path.startswith(k[:-1])]
            page = PAGES[max(prefixes, key=len)] if prefixes else None
        if page is None:
            code, body, ct, extra = 404, b"Not found", "text/plain", {}
        else:
            code = int(page.get("status", 200))
            body = page.get("body", "").encode()
            ct = page.get("ct", "text/html")
            extra = page.get("headers", {})
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(min(length, 65536)).decode("utf-8", "replace"))
        self.do_GET(form.get("action", [None])[0])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
