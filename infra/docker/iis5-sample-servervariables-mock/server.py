#!/usr/bin/env python3
"""IIS 5.0 sample ServerVariables_Jscript.asp mock (no CVE).

ISV_MODE
  vuln      the sample page lists the server variables (placeholder values)
  patched   the sample tree is absent (404)
  catchall  every path returns the listing (the absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ISV_MODE", "patched")
PAGE = "<html><table><tr><td>PATH_TRANSLATED</td><td>C:\\placeholder</td></tr><tr><td>SERVER_SOFTWARE</td><td>Microsoft-IIS/5.0</td></tr></table></html>"
PATH = "/iissamples/sdk/asp/interaction/ServerVariables_Jscript.asp"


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
        if MODE == "vuln" and self.path == PATH:
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
