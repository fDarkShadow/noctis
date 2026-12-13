#!/usr/bin/env python3
"""DocMGR mock — /docmgr/index.php welcome page and /docmgr/history.php?f=<value>.

DMG_MODE:
  vuln     f is printed raw into an inline script
  patched  f is HTML-escaped (quotes become &quot;)
  always   every request returns a page mirroring the raw request line (echo/honeypot, must stay clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("DMG_MODE", "patched")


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
        if MODE == "always":
            return self._send(200, "<html><body>%s</body></html>" % self.path)
        u = urlsplit(self.path)
        if u.path == "/docmgr/index.php":
            return self._send(200, "<html><body>>Welcome to DocMGR</body></html>")
        if u.path == "/docmgr/history.php":
            f = unquote(u.query[2:]) if u.query.startswith("f=") else ""
            if MODE != "vuln":
                f = html.escape(f)
            return self._send(200, "<html><script>loadHistory(\"%s\");</script></html>" % f)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
