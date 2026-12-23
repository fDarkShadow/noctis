#!/usr/bin/env python3
"""Mock of the WooCommerce Product Table Lite search box (CVE-2026-2232).

WCPT_MODE: vuln (4.6.2), patched (4.6.3), nopage (4.6.2, no table with a search box), other (another plugin).
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WCPT_MODE", "patched")
VERSION = "4.6.3" if MODE == "patched" else "4.6.2"
TITLE = "Another Plugin" if MODE == "other" else "Product Table and List Builder for WooCommerce Lite"
README = ("=== %s ===\nStable tag: trunk\n\n== Changelog ==\n\n= %s (28th October '25) =\n* Release.\n"
          % (TITLE, VERSION))
TABLE = '<div class="wcpt-search"><input type="search" name="10_search_1" value=""></div>'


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
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == "/wp-content/plugins/wc-product-table-lite/readme.txt":
            return self._send(200, README, "text/plain")
        if url.path == "/wp-admin/admin-ajax.php" and q.get("action") == "wcpt_ajax" and q.get("id") == "10":
            m = re.search(r"%'/\*\*/or/\*\*/.*sleep\(([0-9.]+)\)", q.get("10_search_1", ""))
            if m and MODE == "vuln":
                time.sleep(min(float(m[1]), 2) * 3)  # several queries carry the keyword
            return self._send(200, TABLE)
        if url.path == "/" and q.get("rest_route") == "/wp/v2/pages" and MODE != "nopage":
            return self._send(200, json.dumps([{"content": {"rendered": TABLE}}]), "application/json")
        if url.path == "/":
            return self._send(200, "<html><title>Shop</title></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
