#!/usr/bin/env python3
"""QPixel category and suggested edit queue pages (CVE-2025-22138).

QPIXEL_MODE=vuln     category 3 is restricted: its page is 404, its queue is served
QPIXEL_MODE=patched  the queue of category 3 is 404 too
QPIXEL_MODE=public   no restricted category
QPIXEL_MODE=other    the same answers from a site that is not QPixel
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("QPIXEL_MODE", "patched")
HEADTAG = '<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@codidact/co-design@latest/dist/codidact.css" />'
if MODE == "other":
    HEADTAG = ""
CATEGORIES = {1, 2, 3}
RESTRICTED = set() if MODE == "public" else {3}


def page(title, body):
    return f"<!DOCTYPE html>\n<html><head><title>\n  {title} - Lab\n</title>\n{HEADTAG}\n</head><body>\n{body}\n</body></html>\n"


QUEUE = '<h1>Suggested Edits</h1>\n<p class="is-lead">Suggested edits for review.</p>\n<p>Q&amp;A: <strong>Restricted post title</strong></p>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path).path.strip("/").split("/")
        if parts == ["categories"]:
            return self._send(200, page("Categories", "<h1>Categories</h1>"))
        if len(parts) >= 2 and parts[0] == "categories" and parts[1].isdigit() and int(parts[1]) in CATEGORIES:
            number = int(parts[1])
            if len(parts) == 2 and number not in RESTRICTED:
                return self._send(200, page("Category", "<h1>Q&amp;A</h1>"))
            if parts[2:] == ["suggested-edits"] and not (MODE == "patched" and number in RESTRICTED):
                return self._send(200, page("Suggested Edits", QUEUE))
        return self._send(404, page("Not Found", "<h1>404</h1>"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
