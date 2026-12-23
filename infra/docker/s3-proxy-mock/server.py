#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("S3PROXY_MODE", "patched") == "vuln"
# "open": target without a protected rule (404). "login": every path protected (401). "other": another web server that
# also echoes the path. "proxied": no cache headers (nginx in front). "header": header authentication (401).
VARIANT = os.environ.get("MOCK_VARIANT", "")
PAGE = "<!DOCTYPE html>\n<html>\n  <body>\n    %s\n  </body>\n</html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, inner, proxy=True):
        body = (PAGE % inner).encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if proxy and VARIANT not in ("proxied", "header"):
            self.send_header("Cache-Control", "no-cache, no-store, no-transform, must-revalidate, private, max-age=0")
            self.send_header("X-Accel-Expires", "0")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if VARIANT == "other":
            self._send(404, "<h1>Not Found %s</h1>" % path, proxy=False)
        elif not VULN and "/../" in path:
            self._send(400, "<h1>Bad Request</h1>\n    <p>path traversal detected</p>")
        elif VARIANT == "open":
            self._send(404, "<h1>Not Found %s</h1>" % path)
        elif VARIANT == "login":
            self._send(401, "<h1>Unauthorized</h1>\n    <p>no basic auth detected in request</p>")
        elif VARIANT == "header":
            self._send(401, "<h1>Unauthorized</h1>\n    <p>cannot find username/email value from header</p>")
        else:
            self._send(403, "<h1>Forbidden</h1>\n    <p>no resource found for path %s and method GET => Forbidden access</p>" % path)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
