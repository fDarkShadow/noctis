#!/usr/bin/env python3
"""AContent mock — /AContent/home/index.php landing + oauth/lti/common/tool_provider_outcome.php?url=<path> inclusion.

ACLFI_MODE:
  vuln     url=../../../include/config.inc.php returns the config constants, other files a warning
  patched  url is ignored (blank 200)
  always   every request returns the config constants (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("ACLFI_MODE", "patched")
CONFIG = ("<?php\n/* AContent configuration */\ndefine('DB_USER', 'acontent');\ndefine('DB_PASSWORD', 'secret');\n"
          "define('DB_HOST', 'localhost');\n")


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
        if u.path == "/AContent/home/index.php":
            return self._send(200, "<html><title>AContent</title><body><a>AContent</a></body></html>")
        if u.path != "/AContent/oauth/lti/common/tool_provider_outcome.php":
            return self._send(404, "Not found")
        q = unquote(u.query)
        if MODE == "always":
            return self._send(200, CONFIG)
        if MODE == "vuln" and "url=" in q:
            url = q.split("url=", 1)[1]
            if url == "../../../include/config.inc.php":
                return self._send(200, CONFIG)
            return self._send(200, "Warning: include(" + url + "): failed to open stream")
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
