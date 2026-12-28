#!/usr/bin/env python3
"""WordPress with Permalink Manager Lite (CVE-2024-8195).

PM8195_MODE: vuln (2.4.4, debug dump on ?debug_redirect=1), patched (2.4.4.1), patched_debug (2.4.4.1 with the
debug mode on: shorter dump), readme_only (2.4.4 readme, dump not returned), catchall (same dump on every request).
PM8195_PREFIX: directory WordPress lives under.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PM8195_MODE", "patched")
PREFIX = os.environ.get("PM8195_PREFIX", "")
VERSION = "2.4.4" if MODE in ("vuln", "readme_only") else "2.4.4.1"
README = f"=== Permalink Manager Lite ===\nContributors: mbis\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Release.\n"


def dump(keys):
    lines = "".join(f"    [{k}] =&gt; {v}\n" for k, v in keys)
    return f'<div class="wp-die-message"><pre style="display:block;">Array\n(\n{lines})\n</pre></div>'


FULL = dump([("query_vars", "Array"), ("redirect_url", "-"), ("redirect_type", "-"), ("queried_object", "-")])
SHORT = dump([("redirect_url", "-"), ("redirect_type", "-")])
PAGE = "<html><body><h1>Just another WordPress site</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(500, FULL)
        if url.path == PREFIX + "/wp-content/plugins/permalink-manager/README.txt":
            return self._send(200, README, "text/plain")
        if url.path != PREFIX + "/":
            return self._send(404, "Not found")
        if "debug_redirect" in parse_qs(url.query, keep_blank_values=True):
            if MODE == "vuln":
                return self._send(500, FULL)
            if MODE == "patched_debug":
                return self._send(500, SHORT)
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
