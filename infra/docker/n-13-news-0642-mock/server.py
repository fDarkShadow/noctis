#!/usr/bin/env python3
"""N-13 News admin page mock (CVE-2011-0642).

N13_MODE: vuln (version 4.0) | patched (version 4.1)
N13_VERSION: override the version shown in the header
N13_DIR: install directory, default "" (web root); other paths answer 404
N13_STYLE: "news" (default) real-looking admin login | "generic" a page that names the product only
           in the body text (no N-13 News title) - must stay clean
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("N13_MODE", "patched")
VERSION = os.environ.get("N13_VERSION") or ("4.0" if MODE == "vuln" else "4.1")
DIR = os.environ.get("N13_DIR", "")
STYLE = os.environ.get("N13_STYLE", "news")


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
        if urlsplit(self.path).path != DIR + "/admin.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        elif STYLE == "generic":
            self._send(200, "<html><head><title>Admin</title></head><body>"
                            "<p>Replaces N-13 News 4.0 and 3.7.</p></body></html>")
        else:
            self._send(200, "<html><head><title>N-13 News - Admin login</title></head><body>"
                            "<h1>&nbsp;>N-13 News %s</h1><form method=\"post\">"
                            "<input name=\"password\" type=\"password\"></form></body></html>" % VERSION)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
