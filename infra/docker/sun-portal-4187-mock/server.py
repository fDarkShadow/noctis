#!/usr/bin/env python3
"""Mock for the Sun Java System Portal Server console version page (CVE-2009-4187).

Modes (PSC_MODE): ok (default) serves the version page, catchall serves it for every path.
PSC_VERSION (default 7.2) is the version the page reports.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PSC_MODE", "ok")
VERSION = os.environ.get("PSC_VERSION", "7.2")
PAGE = "/psconsole/faces/common/ProductVersion.jsp"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == PAGE or (MODE == "catchall" and path.startswith("/psconsole/")):
            self._send(200, "<html><head><title>Version</title></head><body>"
                       "<h3>Portal Server Product Version</h3>"
                       f"<p>Version {VERSION}</p>"
                       "<p>Copyright Sun Microsystems, Inc.</p></body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
