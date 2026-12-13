#!/usr/bin/env python3
"""WordPress fgallery_plus plugin album parameter XSS mock.

FGPLUS_MODE:
  vuln     <FGPLUS_DIR>/wp-content/plugins/fgallery_plus/fim_rss.php writes the decoded album value unencoded
  patched  the values are HTML-encoded
  echo     every .php path in the plugin directory writes album unencoded (control must suppress)
FGPLUS_DIR: WordPress directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("FGPLUS_MODE", "patched")
BASE = os.environ.get("FGPLUS_DIR", "").rstrip("/")
PLUGIN = BASE + "/wp-content/plugins/fgallery_plus/"
PAGE = PLUGIN + "fim_rss.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        msgs = parse_qs(u.query).get("album", [])
        if MODE == "patched":
            msgs = [html.escape(m) for m in msgs]
        if u.path == PAGE or (MODE == "echo" and u.path.startswith(PLUGIN) and u.path.endswith(".php")):
            self._send(200, "<html><body><generator>FeedCreator 1.7</generator>%s</body></html>" % "".join("<item><link>http://example.invalid/?album=3%s</link></item>" % m for m in msgs))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
