#!/usr/bin/env python3
"""Cobalt Web Administration Server mock — GET /admin answers 401 with the Cobalt marker.

CWA_MODE:
  vuln     /admin: 401 + Server: CobaltServer + Basic challenge
  patched  /admin: 401 from a generic server (other Server header, Digest challenge)
  echo     every path answers 200 with the strings of the check in the body (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CWA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if MODE == "echo":
            body = ("401 CobaltServer CobaltRQ WWW-Authenticate: Basic realm= %s" % self.path).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
        elif self.path == "/admin":
            body = b"<HTML><BODY>Authorization required</BODY></HTML>"
            self.send_response(401)
            if MODE == "vuln":
                self.send_header("Server", "CobaltServer/1.0")
                self.send_header("WWW-Authenticate", 'Basic realm="Cobalt Administration"')
            else:
                self.send_header("Server", "Apache")
                self.send_header("WWW-Authenticate", 'Digest realm="private", nonce="x"')
            self.send_header("Content-Type", "text/html")
        else:
            body = b"Not found"
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
