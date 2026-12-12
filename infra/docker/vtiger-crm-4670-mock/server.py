#!/usr/bin/env python3
"""vtiger CRM phprint.php reflected XSS mock (CVE-2011-4670).

VTIGER_MODE:
  vuln     <dir>/phprint.php prints action and parenttab raw
  patched  both parameters are HTML-encoded
  echo     honeypot without any vtiger page: every path prints the raw query string
VTIGER_DIR: install folder, default ""; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("VTIGER_MODE", "patched")
DIR = os.environ.get("VTIGER_DIR", "").rstrip("/")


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
        parts = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
            return
        if parts.path != DIR + "/phprint.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        q = parse_qs(parts.query, keep_blank_values=True)
        action = q.get("action", [""])[0]
        tab = q.get("parenttab", [""])[0]
        if MODE != "vuln":
            action, tab = html.escape(action), html.escape(tab)
        self._send(200, "<html><head><title>vtiger CRM - Print</title></head><body>"
                        "<!-- action=%s -->"
                        '<form name="p"><input type="hidden" name="parenttab" value="%s"></form>'
                        "<h1>vtiger CRM 5.2.1</h1></body></html>" % (action, tab))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
