#!/usr/bin/env python3
"""Bugbear.B web backdoor mock.

BUGBEAR_WEB_MODE:
  vuln       /%NETHOOD%/ answers 200 with the "Microsoft Windows Network" view, other paths 404
  patched    404 everywhere
  reflector  honeypot: every path answers 200 with the "Microsoft Windows Network" page (the control must suppress the finding)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BUGBEAR_WEB_MODE", "patched")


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
        if MODE == "reflector" or (MODE == "vuln" and self.path == "/%NETHOOD%/"):
            self._send(200, "<html><head><title>Microsoft Windows Network</title></head><body>Entire Network</body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
