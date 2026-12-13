#!/usr/bin/env python3
"""TA.CMS mock — /cms/?lang=<traversal>%00.png&p_id=60 local file inclusion.

TACMS_MODE:
  vuln     the traversal to /etc/passwd returns the passwd content, other files 404
  patched  the lang parameter is validated: the front page is returned for any value
  always   the front page answers any lang value with passwd content (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("TACMS_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false\n"
FRONT = '<html><body><a href="index.php?module=news">News</a></body></html>'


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
        q = unquote(u.query)
        if u.path in ("/cms/", "/cms/index.php"):
            if not q.startswith("lang="):
                return self._send(200, FRONT)
            if MODE == "always":
                return self._send(200, PASSWD)
            if MODE == "vuln" and q.split("&")[0].startswith("lang=../") and "/etc/passwd\x00" in q.split("&")[0]:
                return self._send(200, PASSWD)
            if MODE == "vuln":
                return self._send(200, "<html><body>Warning: include failed</body></html>")
            return self._send(200, FRONT)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
