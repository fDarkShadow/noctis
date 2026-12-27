#!/usr/bin/env python3
"""XStore shop price filter (CVE-2024-33551 / CVE-2024-33559).

XSTORE_MODE: vuln (SLEEP(n) of max_price delays the shop page), patched (value cast to float) or off (no shop).
XSTORE_README / XSTORE_THEME: version announced by the XStore Core readme / theme style.css (not served when empty;
the theme defaults to 9.3.5 when vuln and 9.3.9 when patched).
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("XSTORE_MODE", "patched")
README = os.environ.get("XSTORE_README", "")
THEME = os.environ.get("XSTORE_THEME", "9.3.5" if MODE == "vuln" else "9.3.9")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/et-core-plugin/readme.txt" and README:
            return self._send(200, f"=== XStore Core ===\nStable tag: {README}\n", "text/plain")
        if url.path == "/wp-content/themes/xstore/style.css" and THEME:
            return self._send(200, f"/*\nTheme Name: XStore\nVersion: {THEME}\n*/\n", "text/css")
        if url.path == "/shop/" and MODE != "off":
            m = re.search(r"AND \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)x\)", parse_qs(url.query).get("max_price", [""])[0])
            if m and MODE == "vuln":
                time.sleep(int(m.group(1)))
            return self._send(200, '<html><body class="woocommerce"><h1>Shop</h1></body></html>')
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
