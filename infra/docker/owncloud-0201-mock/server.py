#!/usr/bin/env python3
"""ownCloud lost-password template mock — query string reflected XSS (CVE-2013-0201).

Environment:
  OWNCLOUD_MODE   vuln | patched (default)
                    vuln:    REQUEST_URI is printed raw into the form action
                    patched: REQUEST_URI is HTML-escaped
  OWNCLOUD_DIR    install path ("" = web root, or "/owncloud")
  OWNCLOUD_PAGE   default | reflector
                    reflector: not ownCloud — any path echoes the raw request
                    target (no password field)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OWNCLOUD_MODE", "patched")
DIR = os.environ.get("OWNCLOUD_DIR", "").rstrip("/")
PAGE = os.environ.get("OWNCLOUD_PAGE", "default")

TEMPLATE = (
    '<form action="%s" method="post"><fieldset>'
    '<input type="password" name="password" id="password" />'
    '<input type="submit" value="Reset password" /></fieldset></form>'
)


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
        target = self.path
        if PAGE == "reflector":
            self._send(200, "<html><body>%s</body></html>" % target)
        elif target.split("?")[0] == DIR + "/core/lostpassword/templates/resetpassword.php":
            uri = target if MODE == "vuln" else html.escape(target)
            self._send(200, "<html><body>%s</body></html>" % (TEMPLATE % uri))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
