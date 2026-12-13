#!/usr/bin/env python3
"""IBM Rational ClearQuest Web mock (CVE-2012-0744).

/cqweb/login serves the ClearQuest Web welcome page. Vuln mode: the Java
security-check URL /cqweb/j_security_check answers a plain GET with a 200 page.
Patched mode: it answers with the "Object not found!" error page (404).
CQ_REPLY=other_product serves a generic page on /cqweb/login (no fingerprint)
while the security-check URL still answers 200: must not be reported.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("CQ_MODE", "patched") == "vuln"
REPLY = os.environ.get("CQ_REPLY", "")

LOGIN = ("<html><head><title>Login</title></head><body><h1>Rational</h1>"
         "<p>Welcome to Rational ClearQuest Web</p><form method='post' "
         "action='j_security_check'></form></body></html>")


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
        path = self.path.split("?")[0]
        if path == "/cqweb/login":
            if REPLY == "other_product":
                return self._send(200, "<html><body>Welcome to the portal</body></html>")
            return self._send(200, LOGIN)
        if path == "/cqweb/j_security_check":
            if VULN_MODE:
                return self._send(200, "<html><body>j_security_check</body></html>")
            return self._send(404, "<html><body><h2>Object not found!</h2></body></html>")
        self._send(404, "<html><body><h2>Object not found!</h2></body></html>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
