#!/usr/bin/env python3
"""Mock of goshs (CVE-2026-40189). Modes: vuln (2.0.0-beta.2), v1 (1.1.4), patched (2.0.0-beta.4),
final (2.0.3), other (another server). CVE-2026-150705: bulk_first (2.1.1), bulk_last (2.1.9),
bulk_before (2.1.0), bulk_after (2.1.10)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GOSHS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return self.server_header()

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def server_header(self):
        v = {"vuln": "v2.0.0-beta.2", "v1": "v1.1.4", "patched": "v2.0.0-beta.4", "final": "v2.0.3",
             "bulk_first": "v2.1.1", "bulk_last": "v2.1.9", "bulk_before": "v2.1.0", "bulk_after": "v2.1.10"}.get(MODE)
        return f"goshs/{v} (linux; go1.24.1)" if v else "SimpleHTTP/0.6 Python/3.12"

    def do_GET(self):
        self._send(200, "<html><head><title>files</title></head><body></body></html>", "text/html")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
