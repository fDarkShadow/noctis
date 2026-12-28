#!/usr/bin/env python3
"""Goodlayers Blocks mock (CVE-2025-23521).

GLB_MODE=vuln     releases up to 1.0.1: the category filter parameters are printed before the page
GLB_MODE=patched  1.0.3: a request without a valid nonce gets an empty page
GLB_MODE=readme   no reflection, the readme still announces 1.0.1
GLB_MODE=echoall  a site with no plugin that repeats the whole request line inside its page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("GLB_MODE", "patched")
PAGE = ('<!DOCTYPE html>\n<html><head><link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css">'
        '</head><body>%s</body></html>\n')
README = "=== Goodlayers Blocks ===\nContributors: goodlayers\nStable tag: %s\n\nA utility plugin.\n"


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

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/goodlayers-blocks/readme.txt" and MODE != "echoall":
            return self._send(200, README % ("1.0.1" if MODE in ("vuln", "readme") else "1.0.3"), "text/plain")
        if url.path != "/":
            return self._send(404, "Not found")
        if MODE == "echoall":
            return self._send(200, PAGE % unquote(self.path))
        q = parse_qs(url.query)
        keys = ("glguCat", "glguSection", "glguPostType")
        if all(k in q for k in keys):
            if MODE == "vuln":
                return self._send(200, " ".join(q[k][0] for k in keys) + PAGE % "")
            if MODE == "patched":
                return self._send(200, "")
        self._send(200, PAGE % "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
