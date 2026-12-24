#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("CUSTOM_API_MODE", "patched") == "vuln"
README = ("=== REST API | Custom API Generator For Cross Platform And Import Export In WP ===\n"
          "Contributors: weboccults\nStable tag: %s\n") % ("2.0.3" if VULN_MODE else "2.0.4")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/import-export-with-custom-rest-api/readme.txt":
            self._send(200, README, "text/plain")
        elif self.path == "/":
            self._send(200, "<html><body>Just another WordPress site</body></html>")
        else:
            self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
