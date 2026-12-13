#!/usr/bin/env python3
"""WordPress Simple Flash Video stats page action XSS mock.

SFV_MODE:
  vuln     <SFV_DIR>/wp-content/plugins/simple-flash-video/stats/ writes the decoded action unencoded
  patched  action is HTML-encoded
  echo     every .php path in the stats directory writes it unencoded (control must suppress)
  nomarker like vuln but the page lacks the title text
SFV_DIR: WordPress directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("SFV_MODE", "patched")
BASE = os.environ.get("SFV_DIR", "").rstrip("/")
STATS = BASE + "/wp-content/plugins/simple-flash-video/stats/"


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
        act = parse_qs(u.query).get("action", [""])[0]
        if MODE == "patched":
            act = html.escape(act)
        if u.path in (STATS, STATS + "index.php") or (MODE == "echo" and u.path.startswith(STATS) and u.path.endswith(".php")):
            title = "" if MODE == "nomarker" else "<h1>Simple Stats</h1>"
            self._send(200, "<html><body>%s<form><input type=\"hidden\" name=\"action\" value=\"%s\"/></form></body></html>" % (title, act))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
