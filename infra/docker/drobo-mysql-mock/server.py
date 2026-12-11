#!/usr/bin/env python3
# Mock for the Drobo 5N2 MySQL DroboApp web API — CVE-2018-14703: the
# unauthenticated GET /mysql/api/droboapp/data returns the MySQL root password.
#
# Modes (DROBOMYSQL_MODE env):
#   vuln    - endpoint answers 200 JSON with the root password (hex string)
#   patched - endpoint requires authentication (401, no secret)
#   soft404 - patched, every path (including the endpoint) answers 200 HTML echoing the path
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("DROBOMYSQL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/mysql/api/droboapp/data":
            if MODE == "soft404":
                self._send(200, "<html><body>Page %s not found</body></html>" % path, "text/html")
            elif MODE == "vuln":
                self._send(200, '{"status":"ok","data":{"username":"root","password":"5f4dcc3b5aa765d61d8327deb882cf99","port":3306}}',
                           "application/json")
            else:
                self._send(401, '{"status":"error","message":"authentication required"}', "application/json")
        elif MODE == "soft404":
            self._send(200, "<html><body>Page %s not found</body></html>" % path, "text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
