#!/usr/bin/env python3
"""Langflow version endpoint (CVE-2026-10134). LANGFLOW_MODE: vuln (1.9.3), patched (1.10.0), post (1.9.3.post1), other (another product)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LANGFLOW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def do_GET(self):
        if self.path == "/api/v1/version":
            version = "1.10.0" if MODE == "patched" else "1.9.3.post1" if MODE == "post" else "1.9.3"
            package = "Another App" if MODE == "other" else "Langflow"
            code, body = 200, '{"version":"%s","main_version":"%s","package":"%s"}' % (version, version, package)
        else:
            code, body = 404, '{"detail":"Not Found"}'
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
