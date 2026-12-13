#!/usr/bin/env python3
"""Liferay Portal upload_progress_poller.jsp uploadProgressId mock (no CVE).

GET <dir>/html/portal/upload_progress_poller.jsp?uploadProgressId=<value>
    reply carries a script statement "parent.<value>.updateUploadProgress(...)"

LUP_MODE:
  vuln     uploadProgressId is printed unencoded
  patched  uploadProgressId is reduced to word characters
  echo     honeypot: every path prints every query value unencoded
LUP_DIR: application folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("LUP_MODE", "patched")
DIR = os.environ.get("LUP_DIR", "")
PATH = "/html/portal/upload_progress_poller.jsp"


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
        if u.path != DIR + PATH:
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        pid = params.get("uploadProgressId", "")
        if MODE != "vuln":
            pid = re.sub(r"\W", "", pid)
        self._send(200, "<html><body><script>parent.%s.updateUploadProgress(0, 0);</script></body></html>" % pid)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
