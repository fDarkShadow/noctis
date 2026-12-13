#!/usr/bin/env python3
"""Apache MultiViews (mod_negotiation) mock.

NEG_MODE
  vuln     /index (extension-less) with an unsatisfiable Accept -> 406 + Alternates + <li> list; Accept */* -> 200;
           every other path -> 404
  patched  MultiViews off: every extension-less path -> 404
  blanket  every request, whatever the path or Accept, answers 406 with an Alternates header (controls must catch it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NEG_MODE", "patched")
LIST = "<ul>\n<li><a href=\"index.php\">index.php</a> , type application/x-httpd-php</li>\n<li><a href=\"index.php.bak\">index.php.bak</a></li>\n</ul>"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args): pass

    def _send(self, code, body, extra=None):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _406(self):
        self._send(406, "<html><body><h1>Not Acceptable</h1>" + LIST + "</body></html>",
                   {"Alternates": '{"index.php" 1 {type application/x-httpd-php}}', "Vary": "negotiate,accept"})

    def do_GET(self):
        accept = self.headers.get("Accept", "*/*")
        if MODE == "blanket":
            return self._406()
        if MODE == "vuln" and self.path == "/index":
            if "vttest" in accept:
                return self._406()
            return self._send(200, "<html><body>index</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
