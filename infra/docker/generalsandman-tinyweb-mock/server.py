#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN = os.environ.get("TINYWEB_MODE", "patched") == "vuln"
# "other": a different web server that is traversable too (must not be attributed to TinyWeb)
OTHER = os.environ.get("TINYWEB_VARIANT", "") == "other"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def version_string(self):
        return "nginx/1.24.0" if OTHER else "TinyWeb/0.0.8"

    def do_GET(self):
        path = self.requestline.split(" ")[1]
        if "/../" in path:
            if (VULN or OTHER) and path.endswith("/etc/passwd"):
                return self._send(200, PASSWD, "application/octet-stream")
            return self._send(404, "Not Found")
        self._send(200, "<html><body>TinyWeb</body></html>", "text/html")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
