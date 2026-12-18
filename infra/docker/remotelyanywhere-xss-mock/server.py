#!/usr/bin/env python3
"""RemotelyAnywhere default.html reason reflected XSS mock (no CVE).

RA_MODE
  vuln      Server: RemotelyAnywhere; /default.html reflects the reason parameter unescaped; other pages do not
  patched   same server, reason is HTML-escaped
  catchall  every path reflects reason unescaped (the absent-page control must keep it clean)
  noserver  vulnerable reflection but no RemotelyAnywhere Server header (must not be reported)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("RA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if MODE != "noserver":
            self.send_header("Server", "RemotelyAnywhere")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    @staticmethod
    def _page(val):
        return "<html><head><title>RemotelyAnywhere</title></head><body><p class=\"msg\">" + val + "</p></body></html>"

    def do_GET(self):
        u = urlsplit(self.path)
        val = parse_qs(u.query).get("reason", [""])[0]
        if MODE == "catchall":
            return self._send(200, self._page(val))
        if u.path == "/default.html":
            shown = html.escape(val) if MODE == "patched" else val
            return self._send(200, self._page(shown))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
