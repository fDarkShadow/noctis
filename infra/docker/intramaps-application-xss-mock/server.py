#!/usr/bin/env python3
"""Intramaps ApplicationEngine Application.aspx reflected XSS mock.

INTRAMAPS_XSS_MODE:
  vuln     /IntraMaps/applicationengine/Application.aspx reflects project unescaped
  patched  project is HTML-escaped
  echo     honeypot: any path answers 200 with an IntraMaps title and reflects the project parameter
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("INTRAMAPS_XSS_MODE", "patched")
BASE = "/IntraMaps/applicationengine"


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
    def _page(q):
        return "<html><head><title>IntraMaps</title></head><body>Project %s</body></html>" % q

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query).get("project", [""])[0]
        if MODE == "echo":
            return self._send(200, self._page(q))
        if u.path == BASE + "/":
            return self._send(200, self._page(""))
        if u.path != BASE + "/Application.aspx":
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, self._page(q))
        self._send(200, self._page(html.escape(q)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
