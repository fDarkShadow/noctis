#!/usr/bin/env python3
"""phpinfo() output exposure mock (no CVE).

PHPINFO_MODE
  vuln     /info.php serves a phpinfo() page (other paths 404)
  patched  no phpinfo page anywhere
  echo     every path serves the phpinfo() page (the control request must suppress it)
  partial  /info.php is a 200 page that is not phpinfo() (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PHPINFO_MODE", "patched")
PAGE = (
    "<html><head><title>phpinfo()</title></head><body><div class=\"center\"><table><tr class=\"h\"><td>"
    "<h1 class=\"p\">PHP Version 8.1.2</h1></td></tr></table>"
    "<h2>PHP Credits</h2><p>This program makes use of the Zend Scripting Language Engine: "
    "Zend Engine v4.1.2</p></div></body></html>"
)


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/info.php":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><body>PHP Version info is not available here.</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
