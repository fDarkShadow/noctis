#!/usr/bin/env python3
"""Page mock for the CVE-2024-13554, -1380, -13818, -1368 and -13693 feeds: like http-page-version-mock, plus HEAD.

HPV_PAGES is a JSON object {"/path": {"body": "...", "status": 200, "ct": "text/html", "headers": {"Name": "value"}}}.
Every listed path answers GET (and POST) with that page, every other path answers 404. HEAD answers like GET without the body. A key with a query string
("/?rest_route=/x") answers that exact request first; otherwise the query string is ignored.
A key ending in "*" answers every path with that prefix that no exact key lists (for feeds that request a random path).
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
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_POST(self):
        self.do_GET()

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
