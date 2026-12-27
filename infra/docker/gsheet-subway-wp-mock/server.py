#!/usr/bin/env python3
"""Page mock of the lot 5347 WordPress feeds (CVE-2024-1562, 1584, 1587, 1640, 1678); pages come from the inventory.

HPV_PAGES is a JSON object {"/path": {"body": "...", "status": 200, "ct": "text/html", "headers": {"Name": "value"}}}.
Every listed path answers GET (and POST) with that page, every other path answers 404. A key with a query string
("/?rest_route=/x") answers that exact request first; otherwise the query string is ignored.
A key ending in "*" answers every path with that prefix that no exact key lists (for feeds that request a random path).
HEAD and OPTIONS answer only keys written "HEAD /path" or "OPTIONS /path" (same rules, no body for HEAD). A method with
no such key in HPV_PAGES keeps answering 501.
The same server runs in vuln and patched mode: the announced version is chosen by the inventory, not by the image.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PAGES = json.loads(os.environ.get("HPV_PAGES", "{}"))


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def do_GET(self):
        page = PAGES.get(self.path) or PAGES.get(urlsplit(self.path).path)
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
        self.do_GET()

    def _method_only(self):
        verb = self.command + " "
        keys = {k[len(verb):]: v for k, v in PAGES.items() if k.startswith(verb)}
        if not keys:
            self.send_error(501)
            return
        page = keys.get(self.path) or keys.get(urlsplit(self.path).path)
        if page is None:
            prefixes = [k for k in keys if k.endswith("*") and self.path.startswith(k[:-1])]
            page = keys[max(prefixes, key=len)] if prefixes else {"status": 404, "body": "Not found", "ct": "text/plain"}
        body = page.get("body", "").encode()
        self.send_response(int(page.get("status", 200)))
        self.send_header("Content-Type", page.get("ct", "text/html"))
        for k, v in page.get("headers", {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self._method_only()

    def do_OPTIONS(self):
        self._method_only()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
