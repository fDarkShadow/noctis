#!/usr/bin/env python3
"""Mock of a WooCommerce shop with Improved Sale Badges for CVE-2025-23949.
MOCK_MODE: vuln, version (flaw not reachable, only the affected version shows), patched (newer release, input refused),
catchall (answers the success marker to every request), other (another product)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
BADGE = '<div class="isb_sale_badge isb_style_pop isb_red" data-id="11">-50%</div>'
OPML = '<opml version="1.0">\n<head></head><body></body></opml>'

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._route("")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        self._route(self.rfile.read(length).decode("utf-8", "replace"))

    def _route(self, form):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        post = parse_qs(form)
        if url.path == "/wp-content/plugins/improved-sale-badges-free-version/readme.txt" and MODE not in ("other", "catchall"):
            version = "1.1.0" if MODE == "patched" else "1.0.1"
            self._send(200, "=== Improved Sale Badges - Free Version ===\nStable tag: %s\n" % version, "text/plain")
            return
        if url.path == "/" and query.get("post_type") == ["product"]:
            style = post.get("isb_style", [""])[0]
            if MODE == "catchall":
                self._send(200, "<html><body>" + BADGE + OPML + "</body></html>")
            elif MODE == "vuln" and style == "../../../../../wp-links-opml":
                self._send(200, "<html><body><ul class=\"products\">" + OPML + "</ul></body></html>")
            elif MODE in ("vuln", "patched") and not style:
                self._send(200, "<html><body>" + BADGE + "</body></html>")
            else:
                self._send(200, "<html><body>Shop</body></html>")
            return
        self._send(404, "<html><body>Not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
