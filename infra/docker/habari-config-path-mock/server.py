#!/usr/bin/env python3
"""Habari config.php installation path disclosure mock (no CVE).

HCP_MODE
  vuln      / carries the Habari title; /config.php returns the PHP fatal error (placeholder path)
  patched   / carries the title; /config.php returns an empty 200
  catchall  every path returns the fatal error and the Habari title (the absent-page control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HCP_MODE", "patched")
HOME = "<html><head><title>My Habari</title></head></html>"
ERR = "<br />\n<b>Fatal error</b>:  Class 'Config' not found in <b>/placeholder/habari/config.php</b> on line 2<br />\n"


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
        if MODE == "catchall":
            return self._send(200, HOME + ERR)
        if self.path == "/":
            return self._send(200, HOME)
        if self.path == "/config.php":
            return self._send(200, ERR if MODE == "vuln" else "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
