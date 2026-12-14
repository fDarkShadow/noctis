#!/usr/bin/env python3
"""Apache JServ .jsp path XSS mock (no CVE).

JSV_MODE
  vuln      /a.jsp/<SCRIPT>... gets an error page that reflects the path unescaped; other paths 404
  patched   the error page HTML-escapes the path
  catchall  every request reflects the path unescaped (the non-jsp control must reject it)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("JSV_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Server", "Apache/1.3.12 ApacheJServ/1.1")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, url):
        shown = url if MODE != "patched" else html.escape(url)
        return "<html><body>Not found: " + shown + "</body></html>"

    def do_GET(self):
        url = unquote(self.path)
        if MODE == "catchall" or url.startswith("/a.jsp/"):
            return self._send(200, self._page(url))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
