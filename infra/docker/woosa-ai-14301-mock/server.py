#!/usr/bin/env python3
"""Opvius AI for WooCommerce log download (CVE-2025-14301). Modes: vuln, patched, filtered (affected, read blocked), honeypot (passwd for every file), old_title (1.1.1, former name)."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("WOOSA_MODE", "patched")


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

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

    def do_GET(self):
        if self.path == "/wp-content/plugins/woosa-ai-for-woocommerce/readme.txt":
            version = "1.3.1" if MODE == "patched" else "1.3.0"
            return self._send(200, "=== Integration %s AI for WooCommerce ===\nStable tag: %s\n" % ("Woosa" if MODE == "old_title" else "Opvius", "1.1.1" if MODE == "old_title" else version), "text/plain")
        return self._send(200 if self.path == "/" else 404, "<title>shop</title>")

    def do_POST(self):
        form = parse_qs(self._body())
        path = form.get("wsaw-log[]", [""])[0]
        passwd = "root:x:0:0:root:/root:/bin/bash\n"
        if self.path == "/" and form.get("action") == ["download"]:
            if MODE == "honeypot" or (MODE in ("vuln", "old_title") and path == "/etc/passwd"):
                return self._send(200, passwd, "plain/text")
        return self._send(200, "<title>shop</title>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
