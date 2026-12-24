#!/usr/bin/env python3
"""Product Filter by WBW 2.7.8 (vuln) / 2.8.5 (patched); vuln honours SLEEP(n) in the stock filter value.

WBW_MODE: vuln | patched | nosql (old readme, injection not reachable) | other (not this plugin).
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WBW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "other" and urlsplit(self.path).path == "/wp-content/plugins/woo-product-filter/readme.txt":
            v = "2.8.5" if MODE == "patched" else "2.7.8"
            self._send(200, f"=== Product Filter by WBW ===\nContributors: woobewoo\nStable tag: {v}\n")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        form = parse_qs(data)
        if MODE == "other" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or form.get("action") != ["filtersFrontend"]:
            return self._send(400, "0")
        try:
            value = json.loads(form["filtersDataBackend"][0])[0]["settings"][0]
        except (KeyError, IndexError, ValueError, TypeError):
            value = ""
        m = re.fullmatch(r"%'\) OR \(SELECT 1 FROM \(SELECT SLEEP\((\d+)\)\)x\)-- ", value)
        if m and MODE == "vuln":
            time.sleep(min(int(m.group(1)), 10))
        self._send(200, '{"code":0,"error":false,"data":{"productHtml":""}}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
