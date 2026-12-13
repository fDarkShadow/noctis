#!/usr/bin/env python3
"""Joomla! com_xmap (Xmap) view parameter SQL injection mock.

XMAP_MODE:
  vuln         a single quote in "view" breaks the query and PHP prints a warning
  patched      view is validated, the sitemap is always shown
  alwayswarn   page that prints the same PHP warning on every request (control must reject it)
XMAP_DIR  Joomla folder, default "" (web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

MODE = os.environ.get("XMAP_MODE", "patched")
DIR = os.environ.get("XMAP_DIR", "")
WARN = ("<br />\n<b>Warning</b>:  Invalid argument supplied for foreach() in "
        "<b>/var/www/components/com_xmap/models/xmap.php</b> on line <b>73</b><br />\n")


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
        if parts.path not in (DIR + "/index.php", DIR + "/"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        page = "<html><body>%s<ul class=\"sitemap\"><li>Home</li></ul></body></html>"
        if params.get("option") != "com_xmap":
            self._send(200, "<html><body>Welcome</body></html>")
        elif MODE == "alwayswarn":
            self._send(200, page % WARN)
        elif MODE == "vuln" and "'" in params.get("view", ""):
            self._send(200, page % WARN)
        else:
            self._send(200, page % "")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
