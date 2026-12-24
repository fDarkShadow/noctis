#!/usr/bin/env python3
"""BigAnt Server web console: about page and SaaS registration form. BIGANT_REG=off removes the form."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
REG = os.environ.get("BIGANT_REG", "on") != "off"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/index.php/Ms/Public/about.html":
            version = "5.6.06" if VULN else "5.6.07"
            return self._send(200, '<title>BigAnt Admin </title>\n<label class="control-label">Operating System</label>\n<div class="control-value">Windows</div>\n<label class="control-label">Version</label>\n <div class="control-value">\n  %s\n </div>' % version)
        if self.path == "/index.php/Home/Saas/reg_email.html" and REG:
            return self._send(200, '<div class="form-header">Company Register</div>')
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
