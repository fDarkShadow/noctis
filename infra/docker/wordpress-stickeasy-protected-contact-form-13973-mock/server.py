#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve   # provided by noctis/py-mock-base

# vuln | patched | other | catchall | subdir | moved | nolog | anylog
MODE = os.environ.get("M13973_MODE", "patched")
BASE = "/blog" if MODE == "subdir" else ""
README = BASE + "/wp-content/plugins/stickeasy-protected-contact-form/readme.txt"
VERSION = "1.0.4" if MODE in ("patched", "anylog") else "1.0.2"
TITLE = "=== Another Plugin ===" if MODE == "other" else "=== StickEasy Protected Contact Form ==="

LOG = ("### spcf spam log (rotates at 5242880 bytes) - generated 2027-01-01 14:17:07 ###\n"
       "[2027-01-01 14:17:07] Type: honeypot | IP: 192.0.2.1 | Email: a@example.com | Extra: x | Comment: y\n")
LOGS = [BASE + "/wp-content/uploads/stickeasy-protected-contact-form/spcf-log.txt"]
if MODE == "moved":
    LOGS = [BASE + "/wp-content/spcf-logs/spcf-log.txt"]


def active(h, method, path, query):
    if MODE == "anylog" and path.endswith(".txt") and "/wp-content/plugins/" not in path:
        return h._send(200, LOG) or True
    if MODE in ("vuln", "subdir", "moved") and path in LOGS:
        return h._send(200, LOG) or True
    return False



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
