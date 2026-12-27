#!/usr/bin/env python3
"""WordPress mock for timing-based SQL injection tests (CVE-2024-5057, CVE-2024-52474).

SQLI_PRODUCT: edd | express-pay
SQLI_MODE: vuln (runs the injected SLEEP) | patched | slow (every answer is delayed, clean)
  | blocked (admin-ajax.php answers 403) | stall-once (only the second AJAX call is slow, clean)
SQLI_PREFIX: folder WordPress is installed in, e.g. /blog (default: web root)
SQLI_VERSION: Stable tag of the readme.txt (empty: no readme)
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("SQLI_PRODUCT", "edd")
MODE = os.environ.get("SQLI_MODE", "patched")
VERSION = os.environ.get("SQLI_VERSION", "")
PREFIX = os.environ.get("SQLI_PREFIX", "")
CALLS = [0]

SLUG, TITLE, ACTION = {
    "edd": ("easy-digital-downloads", "Easy Digital Downloads", "edd_download_search"),
    "express-pay": ("express-pay", "Экспресс Платежи платежный модуль", "check_invoice"),
}[PRODUCT]

# The exact shapes that break out of the statement on the real plugins.
INJECTION = {
    "edd": ("s", re.compile(r"^\w+'\)/\*\*/OR/\*\*/\(SELECT/\*\*/\*/\*\*/FROM/\*\*/\(SELECT/\*\*/SLEEP\((\d)\)\)a\)=1#$")),
    "express-pay": ("type_id", re.compile(r"^0 UNION SELECT SLEEP\((\d)\)$")),
}[PRODUCT]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "slow":
            time.sleep(5)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if path == f"/wp-content/plugins/{SLUG}/readme.txt" and VERSION:
            return self._send(200, f"=== {TITLE} ===\nContributors: x\nStable tag: {VERSION}\n\n== Description ==\n", "text/plain; charset=UTF-8")
        if path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        query = parse_qs(url.query)
        if query.get("action") != [ACTION]:
            return self._send(400, "0")
        name, shape = INJECTION
        match = shape.match(query.get(name, [""])[0])
        if MODE == "vuln" and match:
            time.sleep(int(match.group(1)))
        if MODE == "stall-once":
            CALLS[0] += 1
            if CALLS[0] == 2:
                time.sleep(5)
        if PRODUCT == "edd":
            return self._send(200, "[]")
        return self._send(200, '{"status":"fail","message":"An error occurred during the billing process"}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
