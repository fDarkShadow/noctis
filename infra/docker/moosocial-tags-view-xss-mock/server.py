#!/usr/bin/env python3
"""mooSocial tags/view reflected XSS mock (the path is percent-decoded before it is written into the page).

MOOSOCIAL_MODE:
  vuln     /tags/view/<value> writes the decoded value unescaped into the page
  patched  the value is HTML-escaped
  echo     honeypot: every path under any prefix reflects the decoded path unescaped
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("MOOSOCIAL_MODE", "patched")
HOME = "<html><head><title>Home</title></head><body><a href=\"http://www.moosocial.com\">Powered by >mooSocial</a></body></html>"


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
        return "<html><head><title>mooSocial tags</title></head><body><a href=\"/tags/view/%s\">tag</a>>mooSocial</body></html>" % v

    def do_GET(self):
        path = unquote(self.path)
        if MODE == "echo":
            return self._send(200, HOME + self._page(path))
        if path == "/":
            return self._send(200, HOME)
        if not path.startswith("/tags/view/"):
            return self._send(404, "Not found")
        v = path[len("/tags/view/"):]
        self._send(200, self._page(v if MODE == "vuln" else html.escape(v)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
