#!/usr/bin/env python3
"""Netbilling nbmember.cgi cmd=test information disclosure mock (CVE-2004-2732).

NB2732_MODE:
  vuln     <dir>/nbmember.cgi?cmd=test prints the diagnostic report
  patched  the cmd=test option is refused
NB2732_DIR: CGI folder, default "" (web root); other paths answer 404.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("NB2732_MODE", "patched")
DIR = os.environ.get("NB2732_DIR", "").rstrip("/")
REPORT = ("Version: 2.0\nConfig file: /home/nb/nbmember.conf\nPassword file: /home/nb/passwd\n"
          "Password file exists: yes\nPassword file is readable: yes\nPassword file is writable: no\n"
          "SERVER_SOFTWARE Apache/1.3.31\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if parts.path == DIR + "/nbmember.cgi":
            if MODE == "vuln" and params.get("cmd") == "test":
                self._send(200, REPORT)
            else:
                self._send(200, "Netbilling member login\n")
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>", "text/html")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
