#!/usr/bin/env python3
"""Mitel AWC mock — /awcuser/cgi-bin/vcs?xsl=/vcs/vcs_home.xsl&cmd& command execution.

MITELAWC_MODE:
  vuln     evaluates echo NOCTIS$((a*b)) on /awcuser/cgi-bin/vcs only
  patched  the vcs CGI answers 404
  always   echo/honeypot: every /awcuser/ request returns NOCTIS plus a fixed number (must stay clean)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("MITELAWC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = unquote(u.query)
        if MODE == "always" and u.path.startswith("/awcuser/"):
            self._send(200, "NOCTIS12345678\n")
        elif MODE == "vuln" and u.path == "/awcuser/cgi-bin/vcs":
            m = re.search(r"echo NOCTIS\$\(\((\d+)\*(\d+)\)\)", q)
            self._send(200, ("NOCTIS%d\n" % (int(m.group(1)) * int(m.group(2)))) if m else "")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
