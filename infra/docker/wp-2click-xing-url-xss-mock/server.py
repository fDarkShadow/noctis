#!/usr/bin/env python3
"""WordPress 2-Click Social Media Buttons plugin xing-url parameter XSS mock.

XINGURL_MODE:
  vuln     <XINGURL_DIR>/wp-content/plugins/2-click-socialmedia-buttons/libs/xing.php writes the decoded xing-url value unencoded
  patched  the values are HTML-encoded
  echo     every .php path in the plugin directory writes xing-url unencoded (control must suppress)
XINGURL_DIR: WordPress directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("XINGURL_MODE", "patched")
BASE = os.environ.get("XINGURL_DIR", "").rstrip("/")
PLUGIN = BASE + "/wp-content/plugins/2-click-socialmedia-buttons/"
PAGE = PLUGIN + "libs/xing.php"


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
        msgs = parse_qs(u.query).get("xing-url", [])
        if MODE == "patched":
            msgs = [html.escape(m) for m in msgs]
        if u.path == PAGE or (MODE == "echo" and u.path.startswith(PLUGIN) and u.path.endswith(".php")):
            self._send(200, "<html><body>XING/Share%s</body></html>" % "".join("<a href=\"%s\">XING</a>" % m for m in msgs))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
