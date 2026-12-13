#!/usr/bin/env python3
"""Apache Struts config-browser plugin mock.

STRUTS_CB_MODE:
  vuln     /struts2-showcase/config-browser/index.action returns the Configuration Browser page, other paths 404
  patched  the plugin is not deployed (404)
  echo     honeypot: every path returns the page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("STRUTS_CB_MODE", "patched")
BODY = b"<html><head><title>Struts Configuration Browser &gt; Namespaces</title></head><body>Namespaces</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "echo":
            return self._send(200, BODY.replace(b"&gt;", b">"))
        if MODE == "vuln" and path == "/struts2-showcase/config-browser/index.action":
            return self._send(200, BODY.replace(b"&gt;", b">"))
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
