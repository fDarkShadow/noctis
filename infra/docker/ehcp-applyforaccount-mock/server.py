#!/usr/bin/env python3
"""EHCP mock — FTP account request page reachable without login.

EHCP_MODE:
  vuln     /vhosts/ehcp/?op=applyforaccount serves the "Apply for ftp account" form with a logout link.
  patched  the same request answers a login page without the form.
  echo     honeypot printing the form on every request under vhosts/ehcp, whatever the op.
EHCP_DIR install folder prefix, default "" (web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("EHCP_MODE", "patched")
DIR = os.environ.get("EHCP_DIR", "")
HOME = ("<html><head><title>EHCP: An OpenSource Easy Hosting Control Panel</title></head><body>"
        "<a href=\"vhosts/ehcp/?op=applyforaccount\">Apply</a></body></html>")
FORM = "<h2>Apply for ftp account</h2><form></form><a href=\"?op=logout\">logout</a>"
LOGIN = "<html><body><h2>Login</h2><form></form></body></html>"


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
        if u.path == DIR + "/index.php":
            return self._send(200, HOME)
        if u.path in (DIR + "/vhosts/ehcp/", DIR + "/vhosts/ehcp"):
            op = parse_qs(u.query, keep_blank_values=True).get("op", [""])[0]
            if MODE == "echo" or (MODE == "vuln" and op == "applyforaccount"):
                return self._send(200, "<html><body>" + FORM + "</body></html>")
            return self._send(200, LOGIN)
        self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
