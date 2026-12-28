#!/usr/bin/env python3
"""Product Table for WooCommerce search box reflection.

WPT_MODE    vuln: search_key is written unescaped into the value attribute.
            patched: it is HTML-encoded (esc_attr).
            none: no page holds a product table, only the readme is served.
WPT_PAGE    path of the page holding the table (default /catalog/), listed by the REST API
WPT_README  readme.txt body
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPT_MODE", "patched")
PAGE = os.environ.get("WPT_PAGE", "/catalog/")
README = os.environ.get("WPT_README", "")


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
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/woo-product-table/readme.txt" and README:
            self._send(200, README, "text/plain")
        elif url.path == "/wp-json/wp/v2/pages" and MODE != "none":
            link = f"http://{self.headers.get('Host')}{PAGE}".replace("/", "\\/")
            self._send(200, '[{"link":"' + link + '"}]', "application/json")
        elif url.path == PAGE and MODE != "none":
            value = query.get("search_key", [""])[0]
            value = html.escape(value) if MODE != "vuln" else value.replace('"', '\\"')
            self._send(200, '<html><body><input data-key="s" value="' + value
                       + '" class="query-keyword-input-box query_box_direct_value" id="single_keyword_14"/></body></html>')
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
