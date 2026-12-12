#!/usr/bin/env python3
"""Ganglia Web views_view.php view_name reflected XSS mock (CVE-2013-0275, CVE-2013-1770).

GANGLIA_MODE:
  vuln     <dir>/views_view.php?add_to_view=1&view_name=X prints X raw in the error message
  patched  X is HTML-encoded
  echo     honeypot without the product error text: every path prints its query string
GANGLIA_DIR: install folder, default "/ganglia"; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("GANGLIA_MODE", "patched")
DIR = os.environ.get("GANGLIA_DIR", "/ganglia")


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
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
            return
        if parts.path != DIR + "/views_view.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        name = parse_qs(parts.query).get("view_name", [""])[0]
        if MODE != "vuln":
            name = html.escape(name)
        self._send(200, "<html><body><div class='ui-state-error'>This should not happen: "
                        "view %s could not be added</div></body></html>" % name)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
