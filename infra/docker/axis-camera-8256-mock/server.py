#!/usr/bin/env python3
"""AXIS camera /view/view.shtml imagePath XSS mock (CVE-2015-8256).

AXIS8256_MODE:
  vuln     imagePath is printed unencoded inside an inline script block
  patched  imagePath is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (names the camera)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("AXIS8256_MODE", "patched")

PAGE = ("<html><head><title>Live view  - AXIS 207</title></head><body>"
        "<h1>Camera</h1><script>var imagePath = '%s';</script></body></html>")


class Handler(BaseHTTPRequestHandler):
    server_version = "Boa/0.94.14rc21"
    sys_version = ""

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
        # raw request line: http.server does not decode the query
        parts = urlsplit(self.path)
        params = parse_qsl(parts.query, keep_blank_values=True)
        if MODE == "echo":
            self._send(200, "<html><title>Live view  - AXIS</title><body>Camera<%s</body></html>"
                       % " ".join(v for _, v in params))
        elif parts.path == "/view/view.shtml":
            value = dict(params).get("imagePath", "")
            if MODE != "vuln":
                value = html.escape(value)
            self._send(200, PAGE % value)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
