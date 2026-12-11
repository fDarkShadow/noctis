#!/usr/bin/env python3
"""Douran Portal mock — download.aspx arbitrary file download (CVE-2011-1569).

Environment:
  DOURAN_MODE  vuln | patched (default)
                 vuln:    download.aspx serves web.config for the crafted name
                 patched: download.aspx rejects it (403)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN = os.environ.get("DOURAN_MODE", "patched") == "vuln"
CONFIG = (b'<?xml version="1.0"?>\n<configuration>\n<configSections>\n</configSections>\n'
          b'<appSettings><add key="DouranLogLocation" value="c:\\logs"/>'
          b'<add key="EnableErrorLog" value="true"/></appSettings>\n'
          b'<connectionStrings><add connectionString="uid=sa;pwd=x"/></connectionStrings>\n'
          b'</configuration>\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if u.path.lower() == "/download.aspx":
            name = q.get("FileNameAttach", [""])[0]
            if VULN and name.lower().startswith("web.config"):
                self._send(200, CONFIG, "application/octet-stream")
            else:
                self._send(403, b"<html><body>Access denied</body></html>")
        else:
            self._send(404, b"<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
