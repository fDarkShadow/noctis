#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# IIS_MODE: vuln (IIS 6.0 SP0 404 page, 2166 bytes), patched (IIS 10.0 404 page), other (IIS 6.0 page of an unknown size)
MODE = os.environ.get("IIS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def version_string(self): return self.srv
    srv = ""

    def do_GET(self):
        if MODE == "vuln":
            body = b"<html>404 " + b"x" * (2166 - 17) + b"</html>"
            srv = "Microsoft-IIS/6.0"
        elif MODE == "other":
            body = b"<html>404 " + b"x" * 500 + b"</html>"
            srv = "Microsoft-IIS/6.0"
        else:
            body = b"<html>404 " + b"x" * (1245 - 17) + b"</html>"
            srv = "Microsoft-IIS/10.0"
        self.srv = srv
        self.send_response(404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
