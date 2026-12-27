#!/usr/bin/env python3
# Mock for CVE-2024-12434 (modes: vuln, patched, asset, libs, other).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SUREMEMBERS_MODE", "patched")


BASE = "/wp-content/plugins/suremembers/"
README = "=== SureMembers ===\nStable tag: %s\n"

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
        if MODE == "other":
            return self._send(404, "Not found")
        if path == BASE + "readme.txt" and MODE in ("vuln", "patched"):
            return self._send(200, README % ("1.10.6" if MODE == "vuln" else "1.10.7"), "text/plain")
        if path == "/" and MODE == "asset":
            return self._send(200, '<html><link href="' + BASE + 'assets/build/frontend.css?ver=1.10.6"></html>')
        if path == "/" and MODE == "libs":
            return self._send(200, '<html><script src="' + BASE + 'assets/js/select2.min.js?ver=1.0.0"></script>'
                              '<script src="' + BASE + 'assets/vendor/jquery.modal.js?ver=1.0.0"></script></html>')
        return self._send(200 if path == "/" else 404, "<html>A blog</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
