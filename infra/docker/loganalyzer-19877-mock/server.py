#!/usr/bin/env python3
"""Adiscon LogAnalyzer login.php referer XSS mock (CVE-2018-19877).

LOGANALYZER19877_MODE:
  vuln     <dir>/login.php prints referer unencoded in a hidden login form field
  patched  referer is HTML-encoded
  echo     honeypot: every path prints every query parameter as an unencoded hidden field, with a LogAnalyzer mention
LOGANALYZER19877_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("LOGANALYZER19877_MODE", "patched")
DIR = os.environ.get("LOGANALYZER19877_DIR", "").rstrip("/")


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
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            fields = "".join('<input type="hidden" name="%s" value="%s">' % (k, v) for k, v in params.items())
            self._send(200, "<html><body><h1>Adiscon LogAnalyzer</h1><form>%s</form></body></html>" % fields)
            return
        if parts.path != DIR + "/login.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        value = params.get("referer", "")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, "<html><head><title>Adiscon LogAnalyzer - Login</title></head><body><h1>Adiscon LogAnalyzer</h1><form><input type=\"hidden\" name=\"referer\" value=\"%s\"></form></body></html>" % value)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
