#!/usr/bin/env python3
"""AdaptBB forum detection mock.

ADAPTBB_MODE
  vuln     <ADAPTBB_DIR>/index.php carries the "Powered by AdaptBB" footer; other paths 404
  patched  an unrelated forum page without the footer
  echo     every path serves the footer (the absent-page control must catch it)
ADAPTBB_DIR  install directory (default /forum)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ADAPTBB_MODE", "patched")
DIR = os.environ.get("ADAPTBB_DIR", "/forum")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args): pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        page = "<html><body><h1>Board index</h1><p>Powered by AdaptBB</p></body></html>"
        if MODE == "echo":
            return self._send(200, page)
        if self.path.split("?")[0] == DIR + "/index.php":
            if MODE == "vuln":
                return self._send(200, page)
            return self._send(200, "<html><body><h1>Board index</h1><p>Powered by OtherBoard</p></body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
