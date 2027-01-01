#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve   # provided by noctis/py-mock-base

# vuln | patched | other | catchall | subdir | noprobe | backport
MODE = os.environ.get("M14043_MODE", "patched")
BASE = "/blog" if MODE == "subdir" else ""
README = BASE + "/wp-content/plugins/tainacan/readme.txt"
VERSION = "1.0.2" if MODE == "patched" else "1.0.1"
TITLE = "=== Another Plugin ===" if MODE == "other" else "=== Tainacan ==="

def active(h, method, path, query):
    if method != "POST" or path != BASE + "/" or not query.get("rest_route", [""])[0].startswith("/tainacan/v2/"):
        return False
    if MODE in ("vuln", "subdir"):
        return h._send(400, '{"error_message":"Body cannot be empty.","item":""}', "application/json") or True
    if MODE in ("patched", "backport"):
        return h._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.",'
                            '"data":{"status":401}}', "application/json") or True
    return h._send(404, '{"code":"rest_no_route","message":"No route","data":{"status":404}}', "application/json") or True



class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self, method):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>", "text/html")
        if MODE != "other" and active(self, method, url.path, parse_qs(url.query)):
            return
        if method == "GET" and url.path == README:
            return self._send(200, TITLE + "\nContributors: x\nStable tag: " + VERSION + "\n\nText.\n")
        self._send(404, "Not found")

    def do_GET(self): self.handle_any("GET")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.handle_any("POST")


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
