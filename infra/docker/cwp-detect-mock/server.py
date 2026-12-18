#!/usr/bin/env python3
"""CWP (Control WebPanel) detection mock.

CWD_MODE:
  vuln     /login/index.php: CWP login page, with a cwpsrv Server header
  patched  generic page
  echo     every path answers 200 and reflects the path (no CWP marker: must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("CWD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return "cwpsrv" if MODE == "vuln" else "nginx"

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            code, body = 200, "<html><body>CWP %s</body></html>" % path
        elif path == "/login/index.php" and MODE == "vuln":
            code, body = 200, "<html><head><title>Login | CentOS Web Panel</title></head><body>login</body></html>"
        elif path in ("/", "/login/index.php"):
            code, body = 200, "<html><head><title>Welcome</title></head><body>It works</body></html>"
        else:
            code, body = 404, "Not found"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
