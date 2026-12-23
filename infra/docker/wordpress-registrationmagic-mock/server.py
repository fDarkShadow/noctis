#!/usr/bin/env python3
"""WordPress + RegistrationMagic mock: plugin readme only."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("REGISTRATIONMAGIC_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
HTML = "text/html; charset=UTF-8"
JSON = "application/json; charset=UTF-8"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct=HTML, extra=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT != "other" and self.path == "/wp-content/plugins/custom-registration-form-builder-with-submission-manager/readme.txt":
            version = "6.0.9.7" if VULN else "6.0.9.8"
            return self._send(200, f"=== RegistrationMagic - Custom Registration Forms ===\n\nStable tag: {version}\n", "text/plain")
        if VARIANT == "other" and self.path.endswith("/readme.txt"):
            return self._send(200, "=== Another Plugin ===\n\nStable tag: 6.0.9.7\n", "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
