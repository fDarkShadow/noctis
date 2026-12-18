#!/usr/bin/env python3
"""Clearswift MIMEsweeper for SMTP console mock.

CSW_MODE:
  vuln     the logon page carries "MIMEsweeper Manager" and "infoTimeout_persistant"
  patched  the logon page path answers 404
  echo     every path answers 200 with a page that mirrors the request line, without the
           page markers (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CSW_MODE", "patched")
PAGE = (b"<html><head><title>MIMEsweeper Manager - Logon</title>"
        b"<script>var infoTimeout_persistant = 20;</script></head><body>Logon</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, ("<html>page %s</html>" % self.path).encode())
        if MODE == "vuln" and self.path == "/MSWSMTP/Common/Authentication/Logon.aspx":
            return self._send(200, PAGE)
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
