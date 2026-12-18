#!/usr/bin/env python3
"""Autonomic Controls detection mock.

ACD_MODE:
  vuln     every reply carries "Server: Autonomic Controls/1.2"
  patched  generic server header
  echo     generic header, body mentions "Autonomic Controls" (must stay clean: only headers count)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ACD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        server = "Autonomic Controls/1.2" if MODE == "vuln" else "nginx"
        body = "<html><body>Autonomic Controls fans: %s</body></html>" % self.path if MODE == "echo" else "<html><body>Home</body></html>"
        data = body.encode()
        self.send_response(200)
        self.send_header("Server", server)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
