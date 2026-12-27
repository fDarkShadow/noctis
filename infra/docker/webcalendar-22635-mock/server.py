#!/usr/bin/env python3
"""WebCalendar mock for CVE-2024-22635.

HPV_PAGES is a JSON object {"/path": {"body": "...", "status": 200, "headers": {...}, "mode": "reflect"|"escape"}}.
In a page with a "mode", __ETYPE__ is replaced by the eType query parameter, raw ("reflect") or HTML-escaped ("escape").
Every other path answers 404.
"""
import html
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

    def do_GET(self):
        url = urlsplit(self.path)
        page = PAGES.get(url.path)
        if page is None:
            code, body, extra = 404, "Not found", {}
        else:
            code, body, extra = int(page.get("status", 200)), page.get("body", ""), page.get("headers", {})
            mode = page.get("mode")
            if mode:
                etype = parse_qs(url.query).get("eType", ["event"])[0]
                body = body.replace("__ETYPE__", etype if mode == "reflect" else html.escape(etype))
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in extra.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
