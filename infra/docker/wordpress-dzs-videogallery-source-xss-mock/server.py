#!/usr/bin/env python3
"""WordPress DZS Video Gallery plugin ajax.php source mock (no CVE).

GET <dir>/wp-content/plugins/dzs-videogallery/ajax.php?source=<value>

WDZ_MODE:
  vuln     source is printed unencoded inside an attribute value
  patched  source is HTML-escaped
  echo     honeypot: every path prints every query value unencoded
WDZ_DIR: application folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WDZ_MODE", "patched")
DIR = os.environ.get("WDZ_DIR", "")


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
        if u.path != DIR + "/wp-content/plugins/dzs-videogallery/ajax.php":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        name = params.get("source", "")
        if MODE != "vuln":
            name = html.escape(name)
        return self._send(200, "<html><body><input type=\"hidden\" class=\"video\" data-source=\"%s\"></body></html>" % name)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
