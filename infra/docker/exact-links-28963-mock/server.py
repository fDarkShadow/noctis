#!/usr/bin/env python3
"""Exact Links page reader mock. EL_MODE: vuln (3.0.7, route fetches url), patched (3.0.8, a hypothetical fixed release: none is published; route refuses), other (another plugin's readme)."""
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("EL_MODE", "patched")
VERSION = "3.0.7" if MODE != "patched" else "3.0.8"
TITLE = "Another Plugin" if MODE == "other" else "URL Shortener Plugin For WordPress"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/exact-links/readme.txt":
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSION), "text/plain")
        if query.get("rest_route") == ["/exactlinks/v1/get_attributes"] and MODE == "vuln":
            target = query.get("url", [""])[0]
            try:
                urllib.request.urlopen(target, timeout=5).close()
            except Exception:
                pass
            return self._send(200, '{"data":{}}')
        return self._send(404, '{"code":"rest_no_route"}')

class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    serve(Handler, Server)
