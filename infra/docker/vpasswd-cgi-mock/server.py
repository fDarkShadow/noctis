#!/usr/bin/env python3
"""vpasswd.cgi mock.

VPASSWD_MODE:
  vuln       /cgi-bin/vpasswd.cgi and /scripts/vpasswd.cgi answer 200, other paths 404
  patched    CGI absent: 404
  reflector  honeypot: every path answers 200, so the absent-.cgi control must suppress the finding
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VPASSWD_MODE", "patched")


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
        uri = self.path.split("?", 1)[0]
        if MODE == "reflector" or (MODE == "vuln" and uri in ("/cgi-bin/vpasswd.cgi", "/scripts/vpasswd.cgi")):
            self._send(200, "<html><body>Change password</body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
