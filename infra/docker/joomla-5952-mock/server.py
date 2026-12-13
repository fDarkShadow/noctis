#!/usr/bin/env python3
"""Joomla FreiChat chat.php id XSS mock (CVE-2013-5952).

JOOMLA5952_MODE:
  vuln     chat.php prints id unencoded inside an inline script
  patched  id is HTML-encoded
  echo     honeypot: chat.php prints every query value unencoded and carries the chat title
JOOMLA5952_DIR: install path, default ""; other paths answer 404.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("JOOMLA5952_MODE", "patched")
DIR = os.environ.get("JOOMLA5952_DIR", "")
CREDIT = "<title>Chat</title><h1>Chat</h1><a>Chat</a>"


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
        if parts.path != DIR + "/freichat/client/chat.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "echo":
            self._send(200, "<html><body>%s %s</body></html>" % (" ".join(params.values()), CREDIT))
            return
        idv = params.get("id", "1")
        if MODE != "vuln":
            idv = html.escape(idv)
        self._send(200, "<html><body>%s<script>var id = \"%s\";</script></body></html>" % (CREDIT, idv))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
