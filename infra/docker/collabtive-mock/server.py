#!/usr/bin/env python3
"""Collabtive mock — CVE-2010-5284 (thumb.php pic reflected XSS).

COLLABTIVE_MODE:
  vuln     thumb.php prints ?pic= unencoded in its "file=" error line.
  patched  same page, ?pic= HTML-encoded.
  reflect  every .php path echoes the query (generic reflector, not Collabtive).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("COLLABTIVE_MODE", "patched")
DIRS = ("", "/collabtive", "/collab")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        is_thumb = u.path in tuple(d + "/thumb.php" for d in DIRS)
        if not is_thumb and not (MODE == "reflect" and u.path.endswith(".php")):
            return self._send(404, "Not found")
        pic = parse_qs(u.query, keep_blank_values=True).get("pic", [""])[0]
        shown = pic if MODE in ("vuln", "reflect") else html.escape(pic)
        return self._send(200, "<hr color='red'><font color='red'><b>The file does not exist</b></font><br>"
                               " file=<b>/var/www/collabtive/%s</b><hr color='red'>" % shown)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
