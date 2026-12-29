#!/usr/bin/env python3
"""AbanteCart SEO page XSS mock (CVE-2025-40626, CVE-2025-40627).

ABC_SEO_MODE
  vuln      /about_us, /eyes and their index.php routes decode noctis twice and write it raw into the currency links
  patched   the value comes back percent-encoded
  catchall  every request, the home route included, writes it raw (the home-route control must keep it clean)
  other     same pages as vuln without the AbanteCart generator tag
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ABC_SEO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        value = unquote(q.get("noctis", [""])[0])
        rt = q.get("rt", [""])[0]
        page = u.path in ("/about_us", "/eyes") or rt in ("content/content", "product/category")
        if MODE != "catchall" and not (page and MODE in ("vuln", "other")):
            value = quote(value)
        generator = "" if MODE == "other" else '<meta name="generator" content="AbanteCart v1.4.0 - Open Source eCommerce solution" />'
        self._send(200, "<html><head>" + generator + '</head><body><a class="dropdown-item" href="http://shop/about_us?noctis='
                   + value + '&amp;currency=EUR">Euro</a></body></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
