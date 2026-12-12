#!/usr/bin/env python3
"""glFusion Media Gallery xppubwiz.php PATH_INFO reflected XSS mock (CVE-2013-1466).

GLFUSION_MODE:
  vuln     <dir>/admin/plugins/mediagallery/xppubwiz.php/<x> prints <x> raw in the login form
  patched  the path information is HTML-encoded
  echo     honeypot without the glFusion footer: every path prints its decoded path
GLFUSION_DIR: install folder, default "/glfusion"; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("GLFUSION_MODE", "patched")
DIR = os.environ.get("GLFUSION_DIR", "/glfusion")
PAGE = DIR + "/admin/plugins/mediagallery/xppubwiz.php"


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
        path = unquote(urlsplit(self.path).path)
        if MODE == "echo":
            self._send(200, "<html><body>User Name Password %s</body></html>" % path)
            return
        if path == DIR + "/index.php":
            self._send(200, "<html><body><p>Powered by <a href='https://www.glfusion.org'>glFusion</a></p></body></html>")
            return
        if path == PAGE or path.startswith(PAGE + "/"):
            extra = path[len(PAGE):]
            if MODE != "vuln":
                extra = html.escape(extra)
            self._send(200, "<html><body><form action='%s' method='post'>User Name <input name='loginname'>"
                            "Password <input name='passwd' type='password'></form></body></html>" % (PAGE + extra))
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
