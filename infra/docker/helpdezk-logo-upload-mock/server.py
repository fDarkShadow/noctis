#!/usr/bin/env python3
"""HelpDEZK Community logo upload folder mock (no CVE).

HD_MODE:
  vuln      /admin/login is HelpDEZK, /app/uploads/logos/ answers an automatic index
  patched   same login page, the upload folder answers 403
  catchall  every GET answers a HelpDEZK-looking page with an index (the control path must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HD_MODE", "patched")
LOGIN = "<html><head><title>helpdezk</title></head><body><a>x</a><span>>helpdezk-community</span><span>>HelpDEZK</span></body></html>"
INDEX = "<html><head><title>Index of /app/uploads/logos</title></head><body><h1>Index of /app/uploads/logos</h1></body></html>"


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
        path = self.path.split("?")[0]
        if MODE == "catchall":
            return self._send(200, LOGIN + INDEX)
        if path == "/admin/login":
            self._send(200, LOGIN)
        elif path == "/app/uploads/logos/":
            self._send(200 if MODE == "vuln" else 403, INDEX if MODE == "vuln" else "Forbidden")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
