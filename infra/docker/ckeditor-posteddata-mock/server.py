#!/usr/bin/env python3
"""CKEditor samples/sample_posteddata.php mock. CKE_MODE: vuln (posted field names reflected raw) | patched
(HTML-escaped). CKE_ECHO=1: every POST under the folder is reflected raw (absent-page control suppresses it).
CKE_DIR: install folder (default /ckeditor)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

VULN = os.environ.get("CKE_MODE", "patched") == "vuln"
ECHO = os.environ.get("CKE_ECHO", "") == "1"
DIR = os.environ.get("CKE_DIR", "/ckeditor")
PAGE = "<html><head><title>Sample</title></head><body><h1>Posted data</h1><pre>%s</pre><p><a href=\"http://ckeditor.com\">CKEditor</a></p></body></html>"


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

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = unquote(self.rfile.read(n).decode("latin-1"))
        if ECHO and self.path.startswith(DIR + "/"):
            return self._send(200, PAGE % raw)
        if self.path == DIR + "/samples/sample_posteddata.php":
            return self._send(200, PAGE % (raw if VULN else html.escape(raw)))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
