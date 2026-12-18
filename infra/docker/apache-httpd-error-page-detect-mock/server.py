#!/usr/bin/env python3
"""Apache HTTP Server error-page detection mock.

AEP_MODE:
  vuln     unknown paths: 404 error page signed "<address>Apache Server at host Port 80</address>", Server: Apache
  fancy    unknown paths: 404 error page with the <address><a href>..</a><span>Apache</span></address> form
  other    footer of another server ("IBM_HTTP_Server Server at ...", must stay clean)
  banner   same page as vuln but Server: Apache/2.4.58 (must stay clean)
  patched  unknown paths: 404 generic page without a signature
  echo     every path answers 404 and reflects the path (no signature: must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("AEP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        server = "Apache"
        if MODE == "echo":
            body = "<html><body>Not found: %s</body></html>" % path
        elif MODE in ("vuln", "banner"):
            body = ("<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1>\n"
                    "<hr>\n<address>Apache Server at localhost Port 80</address>\n</body></html>")
            if MODE == "banner":
                server = "Apache/2.4.58 (Unix)"
        elif MODE == "other":
            body = ("<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1>\n"
                    "<address>IBM_HTTP_Server Server at localhost Port 80</address>\n</body></html>")
        elif MODE == "fancy":
            body = ("<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1>\n"
                    "<address><a href=\"/\">localhost</a> <span>Apache</span></address>\n</body></html>")
        else:
            body = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>"
        data = body.encode()
        self.send_response(404, "Not Found")
        self.send_header("Server", server)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
