#!/usr/bin/env python3
"""Icons Factory readme.txt and its POST handler. vuln_old: old release behind a filter that drops the POST; patched: handler asks for a login; catchall: every POST answers 0."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def do_GET(self):
        if self.path == "/wp-content/plugins/icons-factory/readme.txt":
            v = "1.6.12" if MODE in ("vuln", "vuln_old") else "1.6.13"
            return self._send(200, "=== Icons Factory ===\nStable tag: %s\n" % v, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        data = parse_qs(self._body()).get("icons_factory_json_data", [""])[0]
        if MODE == "catchall":
            return self._send(200, "0")
        m = re.match(r'\{"action":"([^"]+)"', data)
        if MODE != "vuln" or not m:
            return self._send(200, "<html>Home</html>")
        if m.group(1) == "delete_files":
            return self._send(200, "0" if data.endswith('"files":[]}') else "Problems with files - ")
        self._send(200, "Unknown action key %s<!DOCTYPE html><html>Home</html>" % m.group(1))

if __name__ == "__main__":
    serve(Handler, HTTPServer)
