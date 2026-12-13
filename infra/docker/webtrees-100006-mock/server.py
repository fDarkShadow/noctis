#!/usr/bin/env python3
"""Webtrees Google Maps street view map XSS mock (CVE-2014-100006).

WEBTREES100006_MODE:
  vuln     wt_v3_street_view.php prints map unencoded inside an inline script
  patched  map is HTML-encoded
  echo     honeypot: prints every query value unencoded and carries the street view function name
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBTREES100006_MODE", "patched")
STREET = "function toggleStreetView() {}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, cookie=False):
        body = body.encode()
        self.send_response(code)
        if cookie:
            self.send_header("Set-Cookie", "WT_SESSION=abc123def; path=/; HttpOnly")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if parts.path == "/index.php":
            self._send(200, "<html><body>webtrees home</body></html>", cookie=True)
        elif parts.path == "/modules_v3/googlemap/wt_v3_street_view.php":
            if MODE == "echo":
                self._send(200, "<html><body><script>%s</script>%s</body></html>" % (STREET, " ".join(params.values())))
                return
            val = params.get("map", "")
            if MODE != "vuln":
                val = html.escape(val)
            self._send(200, '<html><body><script>%s var map = "%s";</script></body></html>' % (STREET, val))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
