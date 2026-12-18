#!/usr/bin/env python3
"""Apache HTTP Server detection mock (no CVE).

APACHE_DETECT_MODE
  vuln     Server: Apache/2.4.58 (Unix) on every reply
  hidden   Server: Apache (no version)
  status   no Apache Server header, /server-status shows the mod_status page
  patched  Server: nginx/1.25.3, no status page
  lookalike  Server: foo-apache-proxy (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("APACHE_DETECT_MODE", "patched")
SERVER = {
    "vuln": "Apache/2.4.58 (Unix)",
    "hidden": "Apache",
    "status": "nginx",
    "patched": "nginx/1.25.3",
    "lookalike": "foo-apache-proxy/1.0",
}.get(MODE, "nginx")
STATUS = "<html><head><title>Apache Status</title></head><body><h1>Apache Server Status for localhost (via 127.0.0.1)</h1><dl><dt>Server Version: Apache/2.4.58 (Unix)</dt></dl></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code, None)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_response(self, code, message=None):
        # only the Server header we choose, no BaseHTTP default
        self.log_request(code)
        self.send_response_only(code, message)
        self.send_header("Server", SERVER)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "status" and path == "/server-status":
            return self._send(200, STATUS)
        if path == "/":
            return self._send(200, "<html><body>It works</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
