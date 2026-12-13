#!/usr/bin/env python3
"""WordPress Amazon Associate plugin callback parameter XSS mock.

AMZASSOC_MODE:
  vuln     <AMZASSOC_DIR>/wp-content/plugins/wordpress-amazon-associate/servlet/index.php writes the decoded callback value unencoded
  patched  the value is HTML-encoded
  echo     every .php path in the plugin directory writes callback unencoded (control must suppress)
AMZASSOC_DIR: WordPress directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("AMZASSOC_MODE", "patched")
BASE = os.environ.get("AMZASSOC_DIR", "").rstrip("/")
PLUGIN = BASE + "/wp-content/plugins/wordpress-amazon-associate/"
PAGE = PLUGIN + "servlet/index.php"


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
        u = urlsplit(self.path)
        msgs = parse_qs(u.query).get("callback", [])
        if MODE == "patched":
            msgs = [html.escape(m) for m in msgs]
        if u.path == PAGE or (MODE == "echo" and u.path.startswith(PLUGIN) and u.path.endswith(".php")):
            self._send(200, "<html><body>Amazon Associate Search%s</body></html>" % "".join("<input type=\"text\" name=\"callback\" value=\"%s\">" % m for m in msgs))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
