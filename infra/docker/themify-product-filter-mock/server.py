#!/usr/bin/env python3
"""Themify WooCommerce Product Filter (CVE-2024-6027): readme, a shop page with a filter form and its submission.\nMOCK_VARIANT=instock-off: the form does not hide out-of-stock products, so nothing reaches the query.
MOCK_VARIANT=attribute: the form filters on an attribute only, under the field's own title."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus, parse_qsl

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
VERSION = "1.4.9" if VULN else "1.5.0"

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
        if VARIANT == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        if VARIANT == "slow":
            time.sleep(6.5)
        path = self.path.split("?")[0]
        if path == "/wp-content/plugins/themify-wc-product-filter/readme.txt":
            return self._send(200, "=== Themify - WooCommerce Product Filter ===\nStable tag: %s\n" % VERSION, "text/plain")
        if path == "/shop/":
            host = self.headers.get("Host", "localhost")
            return self._send(200, '<form\n data-post-id="11"\n data-slug="myform"\n action="http://%s/filter/"\n method="get"\n>'
                                   '<input type="hidden" name="wpf" value="myform" /><input name="wpf_couleur" /></form>' % host)
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length).decode("latin-1")
        if VARIANT == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        if VARIANT == "slow":
            time.sleep(6.5)
        path = self.path.split("?")[0]
        if path == "/filter/":
            fields = dict(parse_qsl(data, keep_blank_values=True))
            if VULN and VARIANT not in ("instock-off", "slow") and fields.get("wpf") == "myform":
                m = re.match(r'x"\)\) AND 0 UNION SELECT \* FROM \(SELECT SLEEP\((\d)\)\)a JOIN \(SELECT 1\)b#$',
                             unquote_plus(fields.get("wpf_couleur" if VARIANT == "attribute" else "wpf_cat", "")))
                if m:
                    time.sleep(int(m.group(1)))
            return self._send(200, "<html><body>products</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
