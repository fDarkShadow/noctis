#!/usr/bin/env python3
# Mock of SourceCodester Customer Support System 1.0 (CVE-2025-70141), served under /customer_support.
# CSS_MODE: vuln | patched (session required) | root (vuln, installed at the web root) | catchall (every POST answers 1)
#           | other (another application that answers 1 to the same action)
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("CSS_MODE", "patched")
BASE = "" if MODE == "root" else "/customer_support"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == BASE + "/login.php":
            title = "Help Desk" if MODE == "other" else "Customer Support System"
            return self._send(200, "<html><head><title>%s</title></head><body><form id='login-form'></form></body></html>" % title)
        self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, "1")
        if url.path != BASE + "/ajax.php":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(403, "")
        action = parse_qs(url.query).get("action", [""])[0]
        self._send(200, "1" if action == "delete_comment" else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
