#!/usr/bin/env python3
"""Stoneware webNetwork calendar.jsp calendarType reflected XSS mock (CVE-2012-4352).

STONEWARE_MODE:
  vuln     /community/calendar.jsp prints the raw calendarType parameter
  patched  the parameter is HTML-encoded
  echo     honeypot without the Stoneware branding: every path prints the raw query string
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("STONEWARE_MODE", "patched")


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
            return
        if parts.path == "/":
            self._send(200, "<html><head><title>Stoneware webNetwork</title></head>"
                            "<body><h1>>Stoneware</h1></body></html>")
        elif parts.path == "/community/calendar.jsp":
            ct = parse_qs(parts.query).get("calendarType", [""])[0]
            if MODE != "vuln":
                ct = html.escape(ct)
            self._send(200, "<html><body><!-- Stoneware calendar --><input type=hidden name=calendarType "
                            "value=%s></body></html>" % ct)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
