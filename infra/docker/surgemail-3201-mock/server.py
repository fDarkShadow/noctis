#!/usr/bin/env python3
"""SurgeMail SurgeWeb login page mock — CVE-2010-3201 (username_ex XSS, fixed in 4.3g).

SURGEMAIL_MODE:
  vuln     /surgeweb prints the username_ex parameter raw inside the login form
  patched  4.3g+: the value is HTML-encoded
  echo     honeypot: every path prints every query value raw
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SURGEMAIL_MODE", "patched")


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
        q = parse_qs(parts.query)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(sum(q.values(), [])))
            return
        if parts.path != "/surgeweb":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        val = q.get("username_ex", [""])[0]
        if MODE != "vuln":
            val = html.escape(val)
        self._send(200, '<html><body><form><input name="username" value="%s"></form></body></html>' % val)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
