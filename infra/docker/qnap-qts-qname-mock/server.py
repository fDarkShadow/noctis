#!/usr/bin/env python3
"""QNAP QTS mock — login page at / and appRequest.cgi?action=getQPKGDownloads&qname=<value>.

QQN_MODE:
  vuln     qname is HTML-entity decoded and its backtick pairs (and their surrounding spaces) removed before it is printed (builds a live script tag)
  patched  qname is printed HTML-escaped
  always   every request returns a page mirroring the raw request line (echo/honeypot, must stay clean)
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("QQN_MODE", "patched")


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
        if MODE == "always":
            return self._send(200, "<html><body>%s</body></html>" % self.path)
        u = urlsplit(self.path)
        if u.path == "/":
            return self._send(200, "<html><title>QNAP Turbo NAS</title></html>")
        if u.path == "/cgi-bin/application/appRequest.cgi":
            q = unquote(u.query.split("qname=", 1)[1]) if "qname=" in u.query else ""
            if MODE == "vuln":
                q = re.sub(r"\s*``\s*", "", html.unescape(q))
            else:
                q = html.escape(q)
            return self._send(200, "<html><body>QPKG: %s</body></html>" % q)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
