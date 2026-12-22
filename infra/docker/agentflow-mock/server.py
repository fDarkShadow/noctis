#!/usr/bin/env python3
"""Mock for the Flowring Agentflow portal (CVE-2026-2095 presence check).

vuln: /WebAgenda/ answers the portal sign-in page. patched: another product
(no portal). AGENTFLOW_MODE=other answers 200 to everything with an unrelated page.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AGENTFLOW_MODE", "patched")
PAGE = ("<html><head><title>Agentflow Portal</title></head><body>"
        "<form action='/WebAgenda/login.do' method='post'><input name='userid'>"
        "<input type='password' name='password'></form></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "vuln" and path == "/WebAgenda/":
            self._send(200, PAGE)
        elif MODE == "other":
            self._send(200, "<html><head><title>Sign in</title></head><body>Agentflow Portal is not here</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
