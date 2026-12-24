#!/usr/bin/env python3
"""JobHunt Job Alerts readme.txt. JOBALERTS_MODE: vuln (3.6) | patched (3.7). JOBALERTS_VARIANT=other: another plugin."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

VULN = os.environ.get("JOBALERTS_MODE", "patched") == "vuln"


class Handler(Base):
    def do_GET(self):
        if urlsplit(self.path).path != "/wp-content/plugins/jobhunt-notifications/readme.txt":
            return self._send(404, "Not found")
        name = "Job Board Alerts" if os.environ.get("JOBALERTS_VARIANT") == "other" else "JobHunt Job Alerts"
        self._send(200, f"=== {name} ===\nStable tag: {'3.6' if VULN else '3.7'}\n")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
