#!/usr/bin/env python3
"""ArGoSoft Mail Server detection mock.

AGD_MODE:
  vuln     every path: Server header "ArGoSoft Mail Server .NET (1.8.9.9)"
  patched  every path: Server header of a generic web server
  echo     200 page that mentions ArGoSoft Mail Server in the body only (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AGD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        if MODE == "vuln":
            return "ArGoSoft Mail Server .NET (1.8.9.9)"
        return "nginx"

    def do_GET(self):
        if MODE == "echo":
            body = "ArGoSoft Mail Server %s" % self.path
        else:
            body = "Not found"
        data = body.encode()
        self.send_response(200 if MODE == "echo" else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
