#!/usr/bin/env python3
"""ManageEngine EventLog Analyzer login j_username XSS mock (CVE-2014-5103).

EVENTLOG5103_MODE:
  vuln     GET /event/index3.do serves the login page; POST /event/j_security_check prints j_username unencoded
  patched  j_username is HTML-encoded
  echo     honeypot: the login page is served and every POST prints every submitted value unencoded
Any other path answers 404.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("EVENTLOG5103_MODE", "patched")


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
        if urlsplit(self.path).path != "/event/index3.do":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        self._send(200, (
            "<html><head><title>EventLog Analyzer</title></head><body>"
            "<div class='logo'>ManageEngine <span>EventLog Analyzer</span></div>"
            "<h1>ManageEngine EventLog Analyzer</h1><a>ZOHO Corp.</a>"
            "<form method='POST' action='/event/j_security_check'>"
            "<input name='j_username'><input name='j_password' type='password'></form></body></html>"))

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        params = dict(parse_qsl(self.rfile.read(n).decode("latin-1"), keep_blank_values=True))
        if urlsplit(self.path).path != "/event/j_security_check":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "echo":
            self._send(200, "<html><body>Login failed: %s</body></html>" % " ".join(params.values()))
            return
        value = params.get("j_username", "")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, "<html><body>Invalid login for %s</body></html>" % value)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
