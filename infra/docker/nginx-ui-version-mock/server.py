#!/usr/bin/env python3
"""/version.json of Nginx UI, as served without login by the official 2.5.0 and 2.6.0 images.

NGINXUI_MODE:    vuln (2.5.0) | patched (2.6.0)
NGINXUI_VARIANT: "" | other (another product announcing 2.5.0)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VERSION = "2.5.0" if os.environ.get("NGINXUI_MODE", "patched") == "vuln" else "2.6.0"
if os.environ.get("NGINXUI_VARIANT", "") == "other":
    BODY = '{"version":"2.5.0"}'
else:
    BODY = '{"version":"%s","build_id":4,"total_build":537}' % VERSION


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == "/version.json"
        data = (BODY if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "application/json" if found else "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
