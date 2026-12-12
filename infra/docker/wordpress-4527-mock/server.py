#!/usr/bin/env python3
"""WordPress EnvialoSimple vista-previa-form.php reflected XSS mock (CVE-2014-4527).

ENV4527_MODE:
  vuln     the preview page prints FormID and AdministratorID raw inside form fields
  patched  the values are HTML-encoded
  echo     honeypot: every path prints its decoded query string raw
ENV4527_DIR: WordPress folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ENV4527_MODE", "patched")
DIR = os.environ.get("ENV4527_DIR", "")
PAGE = DIR + "/wp-content/plugins/envialosimple-email-marketing-y-newsletters-gratis/paginas/vista-previa-form.php"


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
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
        elif parts.path == PAGE:
            q = parse_qs(parts.query)
            vals = [q.get("FormID", [""])[0], q.get("AdministratorID", [""])[0]]
            if MODE != "vuln":
                vals = [html.escape(v) for v in vals]
            self._send(200, "<html><body><form><input name='FormID' value='%s'>"
                            "<input name='AdministratorID' value='%s'></form></body></html>" % tuple(vals))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
