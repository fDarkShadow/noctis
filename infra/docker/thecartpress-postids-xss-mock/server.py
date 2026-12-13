#!/usr/bin/env python3
"""WordPress CartPress plugin tcp_post_ids parameter XSS mock.

TCPIDS_MODE:
  vuln     <TCPIDS_DIR>/wp-content/plugins/thecartpress/admin/OptionsPostsList.php writes the decoded tcp_post_ids[] value unencoded
  patched  the values are HTML-encoded
  echo     every .php path in the plugin directory writes tcp_post_ids[] unencoded (control must suppress)
TCPIDS_DIR: WordPress directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("TCPIDS_MODE", "patched")
BASE = os.environ.get("TCPIDS_DIR", "").rstrip("/")
PLUGIN = BASE + "/wp-content/plugins/thecartpress/"
PAGE = PLUGIN + "admin/OptionsPostsList.php"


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
        msgs = parse_qs(u.query).get("tcp_post_ids[]", [])
        if MODE == "patched":
            msgs = [html.escape(m) for m in msgs]
        if u.path == PAGE or (MODE == "echo" and u.path.startswith(PLUGIN) and u.path.endswith(".php")):
            self._send(200, "<html><body>TheCartPress options posts list%s</body></html>" % "".join("<p>%s</p>" % m for m in msgs))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
