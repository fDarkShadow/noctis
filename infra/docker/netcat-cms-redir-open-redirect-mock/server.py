#!/usr/bin/env python3
"""NetCat CMS redir module open redirect mock.

NETCAT_MODE:
  vuln     /modules/redir/?&site=<url> answers 302 to the url
  patched  the site parameter is ignored (200 page)
  echo     honeypot: every path with a site parameter answers 302 to it
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("NETCAT_MODE", "patched")
HOME = "<html><head><title>Site</title></head><body>Powered by <a href='http://netcat.ru'>NetCat</a></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        site = parse_qs(u.query).get("site", [""])[0]
        if MODE == "echo" and site:
            return self._send(302, "", {"Location": site})
        if u.path == "/":
            return self._send(200, HOME)
        if u.path == "/modules/redir/":
            if MODE == "vuln" and site:
                return self._send(302, "", {"Location": site})
            return self._send(200, HOME)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
