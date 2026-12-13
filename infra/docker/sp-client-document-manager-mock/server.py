#!/usr/bin/env python3
"""WordPress sp-client-document-manager mock — admin/ajax.php email-vendor reflected XSS.

SPCDM_MODE:
  vuln     the vendor parameter is written unescaped into the "Files Sent to" message
  patched  the vendor parameter is HTML-encoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SPCDM_MODE", "patched")
AJAX = "/wp-content/plugins/sp-client-document-manager/admin/ajax.php"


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
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        q = parse_qs(u.query)
        if u.path != AJAX or q.get("function", [""])[0] != "email-vendor":
            return self._send(404, "Not found")
        vendor = form.get("vendor", [""])[0]
        if MODE != "vuln":
            vendor = html.escape(vendor)
        self._send(200, "<div class=\"updated\">Files Sent to %s</div>" % vendor)

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
