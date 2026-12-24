#!/usr/bin/env python3
import os, re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit, unquote
from mocklib import serve

MODE = os.environ.get("INSERT_PHP_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")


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
        path = urlsplit(self.path).path
        if path != PREFIX + "/wp-content/plugins/insert-php/readme.txt":
            return self._send(404, "Not found")
        if MODE == "other":
            return self._send(200, "=== Other Plugin ===\nStable tag: 1.0\n", "text/plain")
        if MODE == "vuln":
            # 2.x releases up to 2.4 say "trunk" and keep the version in the changelog
            readme = "=== Woody code snippets - Insert Header Footer Code ===\nStable tag: trunk\n\n== Changelog ==\n\n= 2.4.10 =\n* Fix\n\n= 2.4.9 =\n* Fix\n"
        elif MODE == "vuln13":
            readme = "=== Insert PHP ===\nStable tag: trunk\n\n== Changelog ==\n\n= 1.0 =\nFirst.\n\n= 1.3 =\nFix.\n"
        elif MODE == "fixed251":
            readme = "=== Woody code snippets ===\nStable tag: trunk\n\n== Changelog ==\n\n= 2.5.1 =\n* Fix\n\n= 2.4.10 =\n* Fix\n"
        else:
            readme = "=== Woody Code Snippets ===\nStable tag: 2.8.1\n\n== Changelog ==\n\n#### Version 2.8.1\n= 2.4.10 =\n"
        self._send(200, readme, "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
