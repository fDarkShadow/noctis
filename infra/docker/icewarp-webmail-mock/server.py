#!/usr/bin/env python3
# Mock for IceWarp WebMail < 10.3.3 phpinfo() disclosure (CVE-2011-3580).
#   vuln    : GET /webmail/server/ returns a phpinfo() page (a /webmail install);
#             /server/ at the web root is not served.
#   patched : same banner, /webmail/server/ answers 404.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ICEWARP_MODE", "patched") == "vuln"

PHPINFO = (b"<!DOCTYPE html><html><head><title>phpinfo()</title></head><body>"
           b"<table><tr class=\"h\"><td><h1 class=\"p\">PHP Version 5.2.17</h1></td></tr></table>"
           b"</body></html>")


class Handler(BaseHTTPRequestHandler):
    server_version = "IceWarp/10.3.2"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            self._send(200, "<html><body>IceWarp</body></html>")
        elif VULN_MODE and path == "/webmail/server/":
            self._send(200, PHPINFO)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
