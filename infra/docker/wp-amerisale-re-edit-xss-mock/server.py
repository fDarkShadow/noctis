#!/usr/bin/env python3
"""WordPress Amerisale-Re plugin edit parameter XSS mock.

AMERISALE_MODE:
  vuln     <AMERISALE_DIR>/wp-content/plugins/amerisale-re/netriesdetail/upload.php writes the decoded edit value unencoded
  patched  the values are HTML-encoded
  echo     every .php path in the plugin directory writes edit unencoded (control must suppress)
AMERISALE_DIR: WordPress directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("AMERISALE_MODE", "patched")
BASE = os.environ.get("AMERISALE_DIR", "").rstrip("/")
PLUGIN = BASE + "/wp-content/plugins/amerisale-re/"
PAGE = PLUGIN + "netriesdetail/upload.php"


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
        msgs = parse_qs(u.query).get("edit", [])
        if MODE == "patched":
            msgs = [html.escape(m) for m in msgs]
        if u.path == PAGE or (MODE == "echo" and u.path.startswith(PLUGIN) and u.path.endswith(".php")):
            self._send(200, "<html><body>Amerisale-Re upload%s</body></html>" % "".join("<input type=\"hidden\" name=\"edit\" value=\"%s\"/>" % m for m in msgs))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
