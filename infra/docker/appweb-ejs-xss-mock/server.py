#!/usr/bin/env python3
"""Embedthis Appweb Ejscript error page XSS mock.

APPWEB_XSS_MODE:
  vuln     /ejs/<anything> answers an "Ejscript error" page that holds the URL-decoded path unencoded
  patched  the path is HTML-encoded in the error page
  echo     every path reflects the decoded path unencoded, without the Appweb Server header (control must suppress)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("APPWEB_XSS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, server=True):
        body = body.encode()
        self.send_response(code)
        if server:
            self.send_header("Server", "Embedthis-Appweb/3.2.2")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(self.path.split("?")[0])
        if MODE == "echo":
            self._send(200, "<html><body>Not found: %s</body></html>" % path, server=False)
        elif self.path.startswith("/ejs/"):
            shown = path if MODE == "vuln" else html.escape(path)
            self._send(500, "<html><body><h2>Ejscript error</h2><pre>Can't find %s</pre></body></html>" % shown)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
