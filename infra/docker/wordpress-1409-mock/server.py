#!/usr/bin/env python3
"""WordPress CommentLuv _ajax_nonce reflected XSS mock (CVE-2013-1409).

CL1409_MODE:
  vuln     admin-ajax.php?action=cl_ajax answers "error! not authorized" plus the raw _ajax_nonce
  patched  the _ajax_nonce value is HTML-encoded
  echo     honeypot without the plugin: every POST prints its body raw
CL1409_DIR: WordPress folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("CL1409_MODE", "patched")
DIR = os.environ.get("CL1409_DIR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace")
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % raw)
            return
        if self.path != DIR + "/wp-admin/admin-ajax.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        form = parse_qs(raw)
        if form.get("action") != ["cl_ajax"]:
            self._send(200, "0")
            return
        nonce = form.get("_ajax_nonce", [""])[0]
        if MODE != "vuln":
            nonce = html.escape(nonce)
        self._send(200, "error! not authorized %s" % nonce)

    def do_GET(self):
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
