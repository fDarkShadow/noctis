#!/usr/bin/env python3
"""Lotus Domino BaseTarget XSS mock (CVE-2005-3015).

DOMINO3015_MODE: vuln (BaseTarget printed raw into a JS string) | patched (escaped) |
echo (honeypot: every path answers 200 echoing the raw request line, incl. a frame src on /).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("DOMINO3015_MODE", "patched")
FRAME = "/names.nsf?OpenForm&ParentUNID=0&BaseTarget="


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
        raw = unquote(self.path)
        if raw == "/":
            return self._send(200, "<html><frameset><frame src=\"%s\"></frameset></html>" % FRAME)
        if MODE == "echo":
            return self._send(200, "<html><script>var t = \"%s\";</script></html>" % raw)
        if raw.startswith(FRAME):
            target = raw[len(FRAME):]
            if MODE != "vuln":
                target = html.escape(target).replace("\"", "\\x22")
            return self._send(200, "<html><script>var target = \"%s\";</script></html>" % target)
        self._send(404, "<html><body><h1>Error 404</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
