#!/usr/bin/env python3
"""Oracle Web Administration Server mock — GET / answers 401 with the Oracle_Web_Listener banner.

OWA_MODE:
  vuln     401 + Server: Oracle_Web_Listener + Basic challenge
  patched  401 from a generic server (other Server header and realm)
  echo     every request answers 200 with its request line (reflector, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OWA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if MODE == "echo":
            body = ("401 Unauthorized Oracle_Web_Listener WWW-Authenticate: Basic Realm= %s" % self.path).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
        else:
            body = b"<HTML><HEAD><TITLE>Unauthorized</TITLE></HEAD><BODY>Authorization required</BODY></HTML>"
            self.send_response(401)
            if MODE == "vuln":
                self.send_header("Server", "Oracle_Web_listener3.0.2.0.2/2.14FC1")
                self.send_header("WWW-Authenticate", 'Basic realm="Oracle Web Administration Server"')
            else:
                self.send_header("Server", "Apache")
                self.send_header("WWW-Authenticate", 'Digest realm="private", nonce="x"')
            self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
