#!/usr/bin/env python3
"""WordPress + Pods admin-ajax mock, CVE-2026-19598.

PODS_MODE: vuln (guards skipped for JSON requests with meta-box-loader=1) | patched (anonymous hook
removed: "0" 400) | refused (guards always enforced) | catchall (any request gets "[]") | other (no WordPress).
PODS_DIR: WordPress URL prefix.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PODS_MODE", "patched")
DIR = os.environ.get("PODS_DIR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1"))
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, "[]")
        if MODE == "other" or url.path != DIR + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found", "text/plain")
        if MODE == "patched" or form.get("action") != ["pods_admin"] or "application/json" not in self.headers.get("Accept", ""):
            return self._send(400, "0", "text/html; charset=UTF-8")
        if MODE == "vuln" and parse_qs(url.query).get("meta-box-loader") == ["1"] and form.get("method") == ["load_pods"]:
            return self._send(200, "[]")
        return self._send(500, '{"message":"Invalid AJAX request"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
