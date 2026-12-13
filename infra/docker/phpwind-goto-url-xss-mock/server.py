#!/usr/bin/env python3
"""phpwind goto.php url mock (no CVE).

GET <dir>/index.php        page footer "Powered by phpwind"
GET <dir>/goto.php?url=<v> the value is printed inside a link attribute

PWI_MODE:
  vuln     url is printed unencoded
  patched  url is HTML-escaped
  echo     honeypot: every path prints every query value unencoded (no product footer)
PWI_DIR: application folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PWI_MODE", "patched")
DIR = os.environ.get("PWI_DIR", "")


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
        if u.path == DIR + "/index.php":
            return self._send(200, "<html><body><h1>Forum</h1><p>Powered by phpwind</p></body></html>")
        if u.path != DIR + "/goto.php":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        url = params.get("url", "")
        if MODE != "vuln":
            url = html.escape(url)
        self._send(200, "<html><body><a href=\"%s\">continue</a></body></html>" % url)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
