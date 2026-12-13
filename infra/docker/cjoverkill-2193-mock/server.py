#!/usr/bin/env python3
"""CjOverkill trade.php mock (CVE-2004-2193).

CJ_MODE: vuln (version 4.0.3) | patched (version 4.0.4)
CJ_VERSION: override the version shown in the page title
CJ_DIR: install directory, default "" (web root); other paths answer 404
CJ_STYLE: "script" (default) real-looking page | "generic" a 200 page that names the product only in
          body text (no CjOverkill title) - must stay clean
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CJ_MODE", "patched")
VERSION = os.environ.get("CJ_VERSION") or ("4.0.3" if MODE == "vuln" else "4.0.4")
DIR = os.environ.get("CJ_DIR", "")
STYLE = os.environ.get("CJ_STYLE", "script")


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
        if urlsplit(self.path).path != DIR + "/trade.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        elif STYLE == "generic":
            self._send(200, "<html><head><title>Traffic</title></head><body>"
                            "<p>Compatible with CjOverkill Version 4.0.3</p></body></html>")
        else:
            self._send(200, "<html><head><title>CjOverkill Version %s</title></head><body>"
                            "<h1>Traffic trade</h1></body></html>" % VERSION)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
