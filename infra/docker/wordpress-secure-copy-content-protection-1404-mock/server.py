#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve   # provided by noctis/py-mock-base

# vuln | patched | other | catchall | subdir | noprobe | anyjson | backport
MODE = os.environ.get("M1404_MODE", "patched")
BASE = "/blog" if MODE == "subdir" else ""
README = BASE + "/wp-content/plugins/secure-copy-content-protection/README.txt"
VERSION = "4.4.8" if MODE == "patched" else "4.4.7"
TITLE = "=== Another Plugin ===" if MODE == "other" else "=== Secure Copy Content Protection and Content Locking==="

def active(h, method, path, query):
    if MODE == "anyjson":
        return h._send(200, '{"results":[]}', "application/json") or True
    if path != BASE + "/wp-admin/admin-ajax.php":
        return False
    action = query.get("action", [""])[0]
    if MODE in ("vuln", "subdir") and action == "ays_sccp_reports_user_search":
        return h._send(200, '{"results":[]}', "application/json") or True
    if MODE in ("patched", "backport") and action == "ays_sccp_reports_user_search":
        return h._send(403, "-1") or True
    return h._send(400, "0") or True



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
