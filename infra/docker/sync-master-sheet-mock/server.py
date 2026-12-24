#!/usr/bin/env python3
"""WordPress replies for Sync Master Sheet (CVE-2025-68834).

SMS_MODE: vuln (1.1.3) | patched (1.1.4) | noapi (1.1.3 readme only, API off)
          | catchall (readme 1.1.3, every POST accepted on every route) | other
          | plain (vuln on a site without pretty permalinks: only ?rest_route= answers)
          | old (1.0.8: an empty POST would publish a product, the feed must not send it; a POST
          answers 401 here, which drops the version finding and fails the test)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SMS_MODE", "patched")
ACCEPTED = '{"status":"error","message":"Parameter is not found"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/wp-content/plugins/product-sync-master-sheet/readme.txt" and MODE != "other":
            version = {"patched": "1.1.4", "old": "1.0.8"}.get(MODE, "1.1.3")
            return self._send(200, "=== Sync Master Sheet - Product Sync with Google Sheet for WooCommerce ===\n"
                                   "Stable tag: %s\n" % version, "text/plain")
        self._send(404, "Not found", "text/html")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            return self._send(200, ACCEPTED)
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0] if url.path == "/" else ""
        if url.path.startswith("/wp-json/"):
            if MODE == "plain":
                return self._send(404, "Not found", "text/html")
            route = url.path[len("/wp-json"):]
        if route == "/pssg_gsheet_sync/v1/product" and MODE in ("vuln", "plain"):
            return self._send(200, ACCEPTED)
        if route == "/pssg_gsheet_sync/v1/product" and MODE in ("patched", "old"):
            return self._send(401, '{"code":"rest_forbidden","message":"Invalid or missing access key.","data":{"status":401}}')
        self._send(404, '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
