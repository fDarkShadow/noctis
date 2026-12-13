#!/usr/bin/env python3
"""NetWare Management Portal mock (no CVE).

NMP_MODE
  vuln      / returns a page naming "NetWare Server"
  patched   / returns an unrelated page
  catchall  every path returns the NetWare page (the absent-path control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NMP_MODE", "patched")
PAGE = "<html><title>NetWare Server</title><body>NetWare Server Management Portal</body></html>"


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
            return self._send(200, PAGE)
        if self.path == "/" and MODE == "vuln":
            return self._send(200, PAGE)
        if self.path == "/":
            return self._send(200, "<html>It works</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
