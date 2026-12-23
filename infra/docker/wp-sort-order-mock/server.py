#!/usr/bin/env python3
"""WP Sort Order mock. WPSO_MODE: vuln | patched | other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WPSO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE == "other":
            return self._send(200, "<!DOCTYPE html><html><body><pre>Array</pre></body></html>")
        if path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "vuln" and "get_keys=1" in query and "post=999999999" in query and "debug=1" in query:
            return self._send(200, "<pre></pre><pre>Array\n(\n)\n</pre>")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
