#!/usr/bin/env python3
"""trixbox panel variables.txt disclosure mock.

TRIXVAR_MODE:
  vuln     /user/index.php is the trixbox page and /panel/variables.txt serves the panel settings
  patched  /panel/variables.txt is forbidden
  echo     honeypot: every path returns the trixbox page title and a text/plain Asterisk body
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TRIXVAR_MODE", "patched")
TITLE = "<html><head><TITLE>trixbox - User Mode</TITLE></head><body>trixbox</body></html>"
VARS = "server=localhost\nport=5038\nmanager=Asterisk Manager Interface\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if MODE == "echo":
            return self._send(200, VARS, "text/plain") if p.startswith("/panel/") else self._send(200, TITLE)
        if p == "/user/index.php":
            return self._send(200, TITLE)
        if p == "/panel/variables.txt" and MODE == "vuln":
            return self._send(200, VARS, "text/plain")
        if p == "/panel/variables.txt":
            return self._send(403, "Forbidden")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
