#!/usr/bin/env python3
"""Xerox DocuShare mock — SQL error on a quote in /dsweb/ResultBackgroundJobMultiple/ (CVE-2014-3138).

Environment:
  DOCUSHARE_MODE   vuln | patched (default)
                     vuln:    a quote in the path segment yields the SQL error page
                     patched: the segment is handled safely (ordinary page)
  DOCUSHARE_DIR    install path ("" = web root, or "/docushare")
  DOCUSHARE_PAGE   default | reflector
                     reflector: not DocuShare — any path echoes the request path
                     (contains the probe label but no SQL error markers)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("DOCUSHARE_MODE", "patched")
DIR = os.environ.get("DOCUSHARE_DIR", "").rstrip("/")
PAGE = os.environ.get("DOCUSHARE_PAGE", "default")

PREFIX = DIR + "/dsweb/ResultBackgroundJobMultiple/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(self.path)
        if PAGE == "reflector":
            self._send(200, "<html><body>Not found: %s</body></html>" % path)
        elif path.startswith(PREFIX):
            seg = path[len(PREFIX):]
            if MODE == "vuln" and "'" in seg:
                self._send(500, "<html><body><h2>Error</h2><b>SQL error.</b>"
                                "<p>Error Code: 1501</p><p>near '%s'</p></body></html>" % seg)
            else:
                self._send(200, "<html><body>No such background job.</body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
