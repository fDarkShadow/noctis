#!/usr/bin/env python3
"""HESK language/en/text.php path info XSS mock (CVE-2011-5287).

HESK_MODE:
  vuln     <dir>/language/en/text.php[/info] prints the request path in a PHP error message, raw
  patched  the path is HTML-encoded
  echo     honeypot: every path is printed back raw
HESK_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("HESK_MODE", "patched")
DIR = os.environ.get("HESK_DIR", "")
SCRIPT = DIR + "/language/en/text.php"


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
        path = unquote(urlsplit(self.path).path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % path)
        elif path == SCRIPT or path.startswith(SCRIPT + "/"):
            shown = path if MODE == "vuln" else html.escape(path)
            self._send(200, "<br />\n<b>Notice</b>: Undefined variable: hesklang in <b>%s</b> on line 1<br />" % shown)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
