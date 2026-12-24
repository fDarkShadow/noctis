#!/usr/bin/env python3
"""Advanced WooCommerce Product Sales Reporting get_products mock (CVE-2025-31553).
PSR_MODE: vuln | patched | blocked (readme answers, admin-ajax.php refused) | other (another plugin's readme).
MOCK_BASE: directory WordPress is installed in ("" for the web root)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PSR_MODE", "patched")
BASE = os.environ.get("MOCK_BASE", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == BASE + "/wp-content/plugins/webd-woocommerce-advanced-reporting-statistics/readme.txt":
            title = "Sales Reporting Addon" if MODE == "other" else "Advanced WooCommerce Product Sales Reporting - Statistics & Forecast "
            version = "4.1.2" if MODE == "patched" else "4.1.1"
            self._send(200, "=== %s ===\nContributors: wpcodefactory\nStable tag: %s\n" % (title, version))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = parse_qs(data)
        if urlsplit(self.path).path != BASE + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif MODE == "blocked":
            self._send(403, "Forbidden")
        else:
            ids = form.get("ids[]", [""])[0]
            legacy = os.environ.get("PSR_STORAGE") == "legacy"
            columns = r"0 product,0 variation,(\d+)\*(\d+) total," + ("0 tax," if legacy else "") + "1 num_products FROM DUAL#"
            m = re.fullmatch(r"'\) UNION SELECT " + columns, ids)
            if form.get("action") != ["get_products"]:
                self._send(400, "0")
            elif MODE == "vuln" and m:
                total = int(m[1]) * int(m[2])
                self._send(200, '{"name":["",""],"total":[%d,0],"products":"<tr><td><\\/td><\\/tr>"}' % total, "application/json")
            else:
                self._send(200, '{"name":[],"total":[],"products":""}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
