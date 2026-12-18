#!/usr/bin/env python3
"""OneOrZero AIMS index.php path-info reflected XSS mock.

OOZX_MODE:
  vuln     index.php/<suffix> writes the decoded suffix into the page unescaped
  patched  the suffix is HTML-escaped
  echo     honeypot: every .php/<suffix> path reflects the suffix (page carries the footer)
OOZX_DIR: application folder, default "/ooz".
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("OOZX_MODE", "patched")
DIR = os.environ.get("OOZX_DIR", "/ooz")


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

    @staticmethod
    def _page(v):
        return ('<html><body><form action="%s">x</form>'
                '<p>Powered by OneOrZero AIMS</p></body></html>' % v)

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        if not path.startswith(DIR + "/"):
            return self._send(404, "Not found")
        rest = path[len(DIR) + 1:]
        script, _, info = rest.partition("/")
        if not script.endswith(".php"):
            return self._send(404, "Not found")
        if script != "index.php" and MODE != "echo":
            return self._send(404, "Not found")
        v = "index.php/" + info if info else "index.php"
        self._send(200, self._page(v if MODE != "patched" else html.escape(v, quote=True)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
