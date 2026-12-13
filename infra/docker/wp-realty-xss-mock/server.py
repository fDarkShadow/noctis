#!/usr/bin/env python3
"""WordPress WP Realty index_ext.php listing_id XSS mock.

WR_MODE:
  vuln     <WR_DIR>/wp-content/plugins/wp-realty/index_ext.php?action=contact_friend&popup=yes writes the decoded listing_id unencoded
  patched  listing_id is HTML-encoded
  echo     every .php path in the plugin directory writes it unencoded (control must suppress)
WR_DIR: WordPress directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("WR_MODE", "patched")
BASE = os.environ.get("WR_DIR", "").rstrip("/")
PLUGIN = BASE + "/wp-content/plugins/wp-realty/"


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
        q = parse_qs(u.query)
        lid = q.get("listing_id", [""])[0]
        if MODE == "patched":
            lid = html.escape(lid)
        form = u.path == PLUGIN + "index_ext.php" and q.get("action") == ["contact_friend"] and q.get("popup") == ["yes"]
        if form or (MODE == "echo" and u.path.startswith(PLUGIN) and u.path.endswith(".php")):
            self._send(200, "<form><input type=\"hidden\" name=\"listing_id\" value=\"%s\"></form>" % lid)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
