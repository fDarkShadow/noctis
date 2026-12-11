#!/usr/bin/env python3
# Mock for CVE-2021-32789 — WooCommerce Blocks 2.5-5.5 Store API
# products/collection-data, calculate_attribute_counts[n][taxonomy] SQL injection.
#
# WCBLOCKS_MODE
#   vuln     : the taxonomy value is concatenated into SQL. The mock decodes the raw
#              query like the real chain (HTTP, PHP, then two urldecode calls) and
#              evaluates `") union all select 1,concat(id,0x3a,<a>*<b>)from wp_users
#              where ID IN (1);` the way MySQL would, adding {"term":"1:<a*b>"}.
#   patched  : taxonomy is bound as a parameter — normal reply, no injected term.
#   echo     : a debug page that answers every request 200 JSON with the raw query —
#              the feed must stay clean (the product is never in the request).
# WCBLOCKS_DIR   WordPress install path (default ""); other paths answer 404.
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WCBLOCKS_MODE", "patched")
DIR = os.environ.get("WCBLOCKS_DIR", "")
ROUTE = "/wc/store/products/collection-data"

INJ = re.compile(
    r'union\s+all\s+select\s+1\s*,\s*concat\(\s*id\s*,\s*0x3a\s*,\s*(\d+)\s*\*\s*(\d+)\s*\)\s*from\s+wp_users',
    re.I,
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.path
        parts = urlsplit(raw)
        path, query = parts.path, parts.query
        if MODE == "echo":
            return self._send(200, json.dumps({"echo": raw}), "application/json")
        if not path.startswith(DIR):
            return self._send(404, "Not found")
        rel = path[len(DIR):]
        if rel.startswith("/index.php"):
            rel = rel[len("/index.php"):]
        if rel == "/wp-json" + ROUTE:
            pass
        elif rel in ("", "/") and ("rest_route=" + ROUTE) in query:
            pass
        else:
            return self._send(404, '{"code":"rest_no_route"}', "application/json")
        terms = []
        if MODE == "vuln":
            # PHP decodes once; the plugin then URL-decodes twice more.
            dec = unquote(unquote(unquote(query)))
            m = INJ.search(dec)
            if m:
                terms.append({"term": "1:%d" % (int(m.group(1)) * int(m.group(2))), "count": 1})
        body = {"price_range": None, "attribute_counts": terms,
                "rating_counts": None, "stock_status_counts": None}
        self._send(200, json.dumps(body, separators=(",", ":")), "application/json; charset=UTF-8")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
