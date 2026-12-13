#!/usr/bin/env python3
"""Wiccle Web Builder / iWiccle member search mock (no CVE).

GET <dir>/index.php?module=members&show=member_search&member_username=<value>

WMS_MODE:
  vuln     member_username is printed unencoded
  patched  member_username is HTML-escaped
  echo     honeypot: every path prints every query value unencoded
WMS_DIR: application folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WMS_MODE", "patched")
DIR = os.environ.get("WMS_DIR", "")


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
        params = dict(parse_qsl(u.query, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
        if u.path != DIR + "/index.php":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        if params.get("module") == "members" and params.get("show") == "member_search":
            name = params.get("member_username", "")
            if MODE != "vuln":
                name = html.escape(name)
            return self._send(200, '<html><body><h1>Members</h1><input type="text" value="x">%s'
                                   "<p>No member found</p></body></html>" % (">" + name))
        self._send(200, "<html><body><h1>Home</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
