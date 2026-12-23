#!/usr/bin/env python3
"""WP Fast Total Search: search page with the WordPress body classes.

WPFTS_MODE: vuln (1.80.280) | patched (1.81.282)
WPFTS_VARIANT: "" | empty (nothing indexed) | assets (no readme) | other (core search, no plugin)   WPFTS_PREFIX: sub-directory
"""
import os
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("WPFTS_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPFTS_VARIANT", "")
PREFIX = os.environ.get("WPFTS_PREFIX", "")
VERSION = "1.80.280" if VULN else "1.81.282"
BASE = "/wp-content/plugins/fulltext-search/"
WORDS = ("banana", "cherry")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = parse_qs(url.query)
        if path == BASE + "readme.txt" and VARIANT not in ("other", "assets"):
            return self._send(200, "=== WP Fast Total Search - The Power of Indexed Search ===\nStable tag: %s\n" % VERSION, "text/plain")
        if path != "/":
            return self._send(404, "Not found")
        if "s" not in query:
            link = '<link href="%s%sstyle/wpfts_autocomplete.css?ver=%s">' % (PREFIX, BASE, VERSION) if VARIANT != "other" else ""
            return self._send(200, '<html>%s<body class="home blog">ok</body></html>' % link)
        term = query["s"][0]
        hit = term in WORDS
        if VULN and VARIANT in ("", "assets") and query.get("sentence") == ["1"]:
            hit = hit or term.endswith('" or 1=1 or "x')
        cls = "search-results" if hit else "search-no-results"
        self._send(200, '<html><body class="search %s">search</body></html>' % cls)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
