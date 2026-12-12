#!/usr/bin/env python3
"""ClanSphere users list where XSS mock (CVE-2014-100010).

CSPHERE100010_MODE:
  vuln     the user list prints where unencoded inside an attribute
  patched  where is HTML-encoded
  echo     honeypot: prints every query value unencoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("CSPHERE100010_MODE", "patched")
HEAD = '<html><head><title>csphere</title></head><body><div class="csphere">>csphere</div>'
FOOT = '<div>Seitentitel. All rights reserved</div></body></html>'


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
        if parts.path != "/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        elif params.get("mod") == "users" and params.get("action") == "list":
            if MODE == "echo":
                self._send(200, HEAD + " ".join(params.values()) + FOOT)
                return
            where = params.get("where", "")
            if MODE != "vuln":
                where = html.escape(where)
            self._send(200, HEAD + '<form><input name="where" value="%s"></form>' % where + FOOT)
        else:
            self._send(200, HEAD + "Home" + FOOT)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
