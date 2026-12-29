#!/usr/bin/env python3
"""Creativeitem Academy LMS mock (CVE-2025-71179): blog and course bundle search.

ACADEMY_MODE: vuln (search text printed raw) | patched (encoded)
ACADEMY_VARIANT: "" | subdir (under /academy) | echo (Academy markers, but every query is printed raw
                 on every page) | other (unrelated server printing the search raw) | script (search echoed into a
                 script string, quote backslash-escaped)
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("ACADEMY_MODE", "patched") == "vuln"
VARIANT = os.environ.get("ACADEMY_VARIANT", "")
PREFIX = "/academy" if VARIANT == "subdir" else ""
META = ('<meta name="author" content="Creativeitem" />'
        '<meta name="description" content="Study any topic, anytime" />')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _page(self, text, meta=META):
        self._send(200, f"<html><head>{meta}</head><body>{text}</body></html>")

    def do_GET(self):
        url = urlsplit(self.path)
        params = parse_qs(url.query)
        searches = {f"{PREFIX}/blogs": "search", f"{PREFIX}/course_bundles/search/query": "string"}
        if VARIANT == "other":
            self._page(params.get("search", [""])[0], meta="")
        elif VARIANT == "echo":
            self._page(unquote(url.query))
        elif url.path == f"{PREFIX}/":
            self._page("Home")
        elif url.path in searches:
            raw = params.get(searches[url.path], [""])[0]
            if VARIANT == "script":
                self._page(f"<script>var s={json.dumps(raw)};</script>")
                return
            shown = raw if VULN else html.escape(raw, quote=True)
            self._page(f'<input type="text" name="{searches[url.path]}" value="{shown}">')
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
