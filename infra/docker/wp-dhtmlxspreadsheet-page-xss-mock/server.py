#!/usr/bin/env python3
"""WordPress dhtmlxspreadsheet plugin page parameter XSS mock.

DHTMLX_MODE:
  vuln     <DHTMLX_DIR>/wp-content/plugins/dhtmlxspreadsheet/codebase/spreadsheet.php writes the decoded page value unencoded
  patched  the values are HTML-encoded
  echo     every .php path in the plugin directory writes page unencoded (control must suppress)
DHTMLX_DIR: WordPress directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("DHTMLX_MODE", "patched")
BASE = os.environ.get("DHTMLX_DIR", "").rstrip("/")
PLUGIN = BASE + "/wp-content/plugins/dhtmlxspreadsheet/"
PAGE = PLUGIN + "codebase/spreadsheet.php"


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
        msgs = parse_qs(u.query).get("page", [])
        if MODE == "patched":
            msgs = [html.escape(m) for m in msgs]
        if u.path == PAGE or (MODE == "echo" and u.path.startswith(PLUGIN) and u.path.endswith(".php")):
            self._send(200, "<html><body><script>window.dhtmlxSpreadSheet = true;</script>%s</body></html>" % "".join("<div id=\"page\">%s</div>" % m for m in msgs))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
