#!/usr/bin/env python3
"""Open-Audit list.php reflected XSS mock.

OPENAUDIT_XSS_MODE:
  vuln     /openaudit/list.php reflects view unescaped
  patched  view is HTML-escaped
  echo     honeypot: any path answers 200 and reflects the view parameter
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OPENAUDIT_XSS_MODE", "patched")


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
        q = parse_qs(u.query).get("view", [""])[0]
        if MODE == "echo":
            return self._send(200, "<html><body>Results for %s</body></html>" % q)
        if u.path != "/openaudit/list.php":
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, "<html><body>Results for %s</body></html>" % q)
        self._send(200, "<html><body>Results for %s</body></html>" % html.escape(q))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
