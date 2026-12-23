#!/usr/bin/env python3
"""social-contact-form readme mock. FORMYCHAT_MODE: vuln | patched | other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FORMYCHAT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] != "/wp-content/plugins/social-contact-form/readme.txt":
            return self._send(404, "Not found")
        title = "=== Another Plugin ===" if MODE == "other" else "=== Contact Form to Chat Apps | Click to Chat to Order - FormyChat ==="
        version = "2.15.8" if MODE == "patched" else "2.15.7"
        readme = (title + "\r\nStable tag: " + version + "\r\n\r\n== Changelog ==\r\n\r\n= "
                  + version + " =\r\n* release\r\n")
        return self._send(200, readme, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
