#!/usr/bin/env python3
"""Mediatrix 4402 login.esp username reflected XSS mock (CVE-2014-1612).

MEDIATRIX_MODE:
  vuln     /login.esp prints the username parameter raw in the login form
  patched  the username is HTML-encoded
  echo     honeypot without the Mediatrix markers: every path prints its query string
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MEDIATRIX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "Mbedthis-Appweb/2.4.2")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
            return
        if parts.path != "/login.esp":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        user = parse_qs(parts.query).get("username", [""])[0]
        if MODE != "vuln":
            user = html.escape(user)
        self._send(200, "<html><head><title>Mediatrix</title></head><body><form method=\"post\">"
                        "<input type=\"text\" name=\"username\" value=\"%s\"></form>"
                        "<p>Media5 Corporation</p></body></html>" % user)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
