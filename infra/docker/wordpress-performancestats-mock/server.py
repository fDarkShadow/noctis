#!/usr/bin/env python3
"""PHP/MySQL CPU performance statistics (CVE-2025-22526).
PERF_MODE: vuln (PHP 7: showgraphpie.php unserializes) | patched (the script rejects serialized objects).
PERF_VARIANT: php8 (the graph script fails on every request; only the readme remains), errors (every
object answers 500), display (the failure is an empty 200 page), other (another product)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PERF_MODE", "patched")
VARIANT = os.environ.get("PERF_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        base = "/wp-content/plugins/mywebtonet-performancestats/"
        url = urlsplit(self.path)
        if url.path == base + "readme.txt":
            if VARIANT == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            if VARIANT == "php8" or (MODE == "vuln" and VARIANT == ""):
                return self._send(200, "=== Plugin Name ===\nContributors: mywebtonet\nStable tag: 1.2.2\n", "text/plain")
        if url.path == base + "showgraphpie.php" and VARIANT != "other":
            header = parse_qs(url.query).get("header", [""])[0]
            if VARIANT == "php8":
                return self._send(500, "")
            if VARIANT == "errors" and header.startswith("O:"):
                return self._send(500, "")
            if MODE == "vuln" and VARIANT in ("", "display") and header.startswith('O:8:"DateTime":'):
                # with display_errors on, the hidden fatal error leaves an empty 200 page
                return self._send(200 if VARIANT == "display" else 500, "")
            return self._send(200, "PNG", "image/png")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
