#!/usr/bin/env python3
"""Brother MFC-J4410DW url parameter XSS mock (CVE-2015-1056).

BROTHER1056_MODE:
  vuln     / prints the url parameter unencoded in a hidden input, on a Brother page
  patched  the query string is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (names the printer)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("BROTHER1056_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "debut/1.20"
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
        page = ("<html><head><title>Brother MFC-J4410DW</title></head><body>%s</body></html>")
        if MODE == "echo":
            self._send(200, page % " ".join(v for _, v in params))
        elif parts.path == "/":
            url = dict(params).get("url", "")
            if MODE != "vuln":
                url = html.escape(url)
            self._send(200, page % ('<input type="hidden" name="url" value="%s">' % url))
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
