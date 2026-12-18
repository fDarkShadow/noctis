#!/usr/bin/env python3
"""HTTP service requiring a client certificate mock.

CLIENTCERT_MODE:
  vuln     every path answers the nginx "No required SSL certificate was sent" 400 page
  patched  normal 200 page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CLIENTCERT_MODE", "patched")
ERR = ("<html>\r\n<head><title>400 No required SSL certificate was sent</title></head>\r\n<body>\r\n"
       "<center><h1>400 Bad Request</h1></center>\r\n<center>No required SSL certificate was sent</center>\r\n"
       "<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        code, body = (400, ERR) if MODE == "vuln" else (200, "<html><body>Welcome</body></html>")
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
