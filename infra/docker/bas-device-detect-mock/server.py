#!/usr/bin/env python3
"""Building Automation Systems BAS device detection mock (no CVE).

BASD_MODE:
  vuln     every path: Server header "BAS920 HTTPserv:00002"
  patched  every path: Server header of a generic web server
  echo     200 page that mentions "BAS920 HTTPserv:00002" in the body only (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BASD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        if MODE == "vuln":
            return "BAS920 HTTPserv:00002"
        return "nginx"

    def do_GET(self):
        body = "BAS920 HTTPserv:00002 %s" % self.path if MODE == "echo" else "Not found"
        data = body.encode()
        self.send_response(200 if MODE == "echo" else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
