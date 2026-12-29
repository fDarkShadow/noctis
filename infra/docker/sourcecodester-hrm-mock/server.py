#!/usr/bin/env python3
# Mock of SourceCodester Human Resource Management System 1.0 (CVE-2025-40686), served under /hrm.
# HRM_MODE: vuln | root (installed at the web root) | patched (no detailview.php) | other (another application)
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("HRM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        base = "" if MODE == "root" else "/hrm"
        if url.path == base + "/index.php":
            if MODE == "other":
                return self._send(200, "<html><head><title>Login Page - HRM</title></head><body><h1>Payroll</h1></body></html>")
            return self._send(200, "<html><head><title>Login Page - HRM</title></head><body><h1>Human Resource Management System</h1></body></html>")
        if url.path == base + "/detailview.php" and MODE != "patched":
            return self._send(302, "", [("Location", "index.php")])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
