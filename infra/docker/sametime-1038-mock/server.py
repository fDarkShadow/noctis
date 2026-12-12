#!/usr/bin/env python3
"""IBM Lotus Sametime stconf.nsf WebMessage messageString XSS mock (CVE-2011-1038).

SAMETIME_MODE:
  vuln     /stconf.nsf/WebMessage prints the messageString parameter unencoded
  patched  messageString is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (the witness must suppress it)
(none)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SAMETIME_MODE", "patched")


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
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != "/stconf.nsf/WebMessage":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        key = params.get("messageString", "")
        if MODE != "vuln":
            key = html.escape(key)
        self._send(200, "<html><body><div class=\"msg\">%s</div></body></html>" % key)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
