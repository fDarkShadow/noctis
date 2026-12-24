#!/usr/bin/env python3
"""linkID phpinfo mock (CVE-2024-12542).

LINKID_MODE
  vuln      /wp-content/plugins/linkid/lib/linkid/linkid-sdk-php/util/index.php answers with a phpinfo() page
  patched   the plugin file is gone (404)
  catchall  every path answers with a phpinfo() page (the absent-file control must catch it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LINKID_MODE", "patched")
TARGET = "/wp-content/plugins/linkid/lib/linkid/linkid-sdk-php/util/index.php"
PHPINFO = ("<!DOCTYPE html><html><head><title>PHP 8.3.6 - phpinfo()</title></head><body>"
           "<h1 class=\"p\">PHP Version 8.3.6</h1></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "catchall" or (MODE == "vuln" and path == TARGET):
            return self._send(200, PHPINFO)
        self._send(404, "<html><body>Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
