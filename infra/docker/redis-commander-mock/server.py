#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("REDISCMD_MODE", "patched") == "vuln"
# "nosso": open instance without single sign-on (not this flaw).
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        sso = "false" if VARIANT == "nosso" else "true"
        if self.path == "/api/v3/auth/status":
            self._send(200, '{"signInRequired":%s,"ssoEnabled":%s,"authenticated":false}'
                       % ("false" if VULN else "true", sso))
        elif self.path == "/api/v3/connections":
            if VULN:
                self._send(200, '[{"id":"R:localhost:6379:0","label":"local","foldingChar":":"}]')
            else:
                self._send(401, '{"title":"Unauthorized","status":401}')
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
