#!/usr/bin/env python3
"""vtiger CRM 5.0.4 phprint.php action parameter XSS mock (CVE-2009-3247).

VTIGER3247_MODE:
  vuln     <dir>/phprint.php?module=Activities prints the action parameter unencoded
  patched  action is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (the witness must suppress it)
VTIGER3247_DIR: vtiger folder, default "/vtigercrm"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("VTIGER3247_MODE", "patched")
DIR = os.environ.get("VTIGER3247_DIR", "/vtigercrm")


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
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/phprint.php" or params.get("module") != "Activities":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        action = params.get("action", "")
        if MODE != "vuln":
            action = html.escape(action)
        self._send(200, '<html><body><!-- print view --><div id="print" data-action="x"></div>action: %s</body></html>' % action)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
