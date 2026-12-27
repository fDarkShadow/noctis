#!/usr/bin/env python3
"""Old Age Home search.php (CVE-2024-40484). Modes (MOCK_MODE): vuln, patched (encoded), other (same echo, another product), root (vuln at the web root)."""
import os
import html
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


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

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode())
        path = "/search.php" if MODE == "root" else "/oahms/search.php"
        if urlsplit(self.path).path != path:
            return self._send(404, "Not found")
        term = form.get("searchdata", [""])[0]
        if MODE == "patched":
            term = html.escape(term, quote=True)
        title = "Guest House" if MODE == "other" else "Old Age Home Management System"
        self._send(200, "<html><head><title>" + title + "</title></head><body>\n"
                        "<h4>Result against \"" + term + "\" keyword</h4></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
