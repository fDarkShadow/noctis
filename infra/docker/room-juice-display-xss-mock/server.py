#!/usr/bin/env python3
"""Room Juice display.php filename XSS mock (no CVE).

RJD_MODE
  vuln      /display.php reflects filename unescaped in a "Nonexistent file" message; other pages do not reflect it
  patched   filename is HTML-escaped
  catchall  every request reflects filename unescaped (the absent-page control must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("RJD_MODE", "patched")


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
        u = urlsplit(self.path)
        name = parse_qs(u.query).get("filename", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html>Nonexistent file: " + name + "</html>")
        if u.path == "/display.php":
            shown = name if MODE == "vuln" else html.escape(name)
            return self._send(200, "<html>Nonexistent file: " + shown + "</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
