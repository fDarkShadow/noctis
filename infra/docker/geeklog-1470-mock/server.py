#!/usr/bin/env python3
"""Geeklog Calendar plugin submit.php calendar_type XSS mock (CVE-2013-1470).

GL1470_MODE:
  vuln     <dir>/submit.php?type=calendar prints calendar_type unescaped; <dir>/admin/moderation.php shows the login form
  patched  calendar_type is HTML-escaped
  echo     honeypot: every path prints every form/query value unescaped (no Geeklog login form)
GL1470_DIR: Geeklog folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("GL1470_MODE", "patched")
DIR = os.environ.get("GL1470_DIR", "")

LOGIN = ("<html><head><title>Geeklog</title></head><body><form>Username: <input name=\"loginname\">"
         "Password: <input name=\"passwd\" type=\"password\"></form>"
         '<a href="https://www.geeklog.net/">Powered by geeklog.net</a></body></html>')
SUBMIT = "<html><head><title>Geeklog</title></head><body><form><input name=\"calendar_type\" value=\"%s\"></form></body></html>"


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

    def _handle(self, params):
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        path = urlsplit(self.path).path
        if path == DIR + "/admin/moderation.php":
            self._send(200, LOGIN)
            return
        if path == DIR + "/submit.php":
            value = params.get("calendar_type", "")
            if MODE != "vuln":
                value = html.escape(value)
            self._send(200, SUBMIT % value)
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_GET(self):
        self._handle(dict(parse_qsl(urlsplit(self.path).query, keep_blank_values=True)))

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        self._handle(dict(parse_qsl(self.rfile.read(n).decode(), keep_blank_values=True)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
