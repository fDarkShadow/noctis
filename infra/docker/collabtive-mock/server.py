#!/usr/bin/env python3
"""Collabtive mock — CVE-2010-5284 (thumb.php pic reflected XSS).

COLLABTIVE_MODE:
  vuln     thumb.php prints ?pic= unencoded in its "file=" error line.
  patched  same page, ?pic= HTML-encoded.
  reflect  every .php path echoes the query (generic reflector, not Collabtive).

CVE-2010-5285 (admin.php edituser CSRF, version fingerprint): the login page
(<dir>/index.php, <dir>/) footer shows the release. COLLABTIVE_VERSION sets it
(default: 0.6.5 in vuln mode, 0.7.1 otherwise; "none" = no version shown).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("COLLABTIVE_MODE", "patched")
VERSION = os.environ.get("COLLABTIVE_VERSION", "0.6.5" if MODE == "vuln" else "0.7.1")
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
        if MODE != "reflect" and u.path in tuple(d + p for d in DIRS for p in ("/index.php", "/")):
            ver = "" if VERSION == "none" else " " + VERSION
            return self._send(200, "<html><head><title>Login @ Collabtive</title></head><body>"
                                   "<form action='manageuser.php?action=login' method='post'>"
                                   "<input name='username'><input name='pass' type='password'></form>"
                                   "<div id='footer'><a href='http://collabtive.o-dyn.de'>Collabtive%s</a>"
                                   "</div></body></html>" % ver)
        is_thumb = u.path in tuple(d + "/thumb.php" for d in DIRS)
        if not is_thumb and not (MODE == "reflect" and u.path.endswith(".php")):
            return self._send(404, "Not found")
        pic = parse_qs(u.query, keep_blank_values=True).get("pic", [""])[0]
        shown = pic if MODE in ("vuln", "reflect") else html.escape(pic)
        return self._send(200, "<hr color='red'><font color='red'><b>The file does not exist</b></font><br>"
                               " file=<b>/var/www/collabtive/%s</b><hr color='red'>" % shown)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
