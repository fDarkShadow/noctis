#!/usr/bin/env python3
"""WordPress PhotoSmash Galleries plugin action parameter XSS mock.

PHOTOSMASH_MODE:
  vuln     <PHOTOSMASH_DIR>/wp-content/plugins/photosmash-galleries/index.php writes the decoded action unencoded
  patched  the action is HTML-encoded
  echo     every .php path in the plugin directory writes the action unencoded (control must suppress)
PHOTOSMASH_DIR: WordPress directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("PHOTOSMASH_MODE", "patched")
BASE = os.environ.get("PHOTOSMASH_DIR", "").rstrip("/")
PLUGIN = BASE + "/wp-content/plugins/photosmash-galleries/"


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
        action = parse_qs(u.query).get("action", [""])[0]
        if MODE == "patched":
            action = html.escape(action)
        if u.path == PLUGIN + "index.php" or (MODE == "echo" and u.path.startswith(PLUGIN) and u.path.endswith(".php")):
            self._send(200, "<html><body>Unknown action: %s</body></html>" % action)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
