#!/usr/bin/env python3
"""Snow Monkey theme with its blog card REST route (CVE-2025-10137).

SM_MODE=vuln fetches any address; patched refuses one carrying a user name, as wp_http_validate_url does, and fetches
the others; other serves another theme with the same route."""
import base64
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SM_MODE", "patched")
THEME = "Some Other Theme" if MODE == "other" else "Snow Monkey"
VERSION = "29.1.6" if MODE == "patched" else "29.1.5"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/themes/snow-monkey/style.css":
            return self._send(200, "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (THEME, VERSION), "text/css")
        if query.get("rest_route") == ["/wp-oembed-blog-card/v1/response"] and query.get("url"):
            self._fetch(query["url"][0])
            return self._send(200, '<div class="wp-oembed-blog-card"></div>')
        self._send(404, "Not found")

    def _fetch(self, address):
        target = urlsplit(address)
        if target.scheme not in ("http", "https") or (MODE == "patched" and target.username is not None):
            return
        headers = {}
        if target.username is not None:
            pair = "%s:%s" % (target.username, target.password or "")
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
            address = target._replace(netloc=target.netloc.rpartition("@")[2]).geturl()
        try:
            urllib.request.urlopen(urllib.request.Request(address, headers=headers), timeout=5).read()
        except Exception:
            pass


if __name__ == "__main__":
    serve(Handler, HTTPServer)
