#!/usr/bin/env python3
# Mock of OAuth2 Proxy with --gcp-healthchecks (CVE-2026-34457, CVE-2026-41059).
# vuln: 7.15.1. patched: 7.15.2. nohealth: 7.15.1 without the health check option.
# catchall: another server answering 200 OK to everything.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OAUTH2_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "OK")
        version = "7.15.2" if MODE == "patched" else "7.15.1"
        healthcheck = self.headers.get("User-Agent") == "GoogleHC/1.0"
        if MODE == "vuln" and healthcheck:
            return self._send(200, "OK")
        if self.path == "/oauth2/auth":
            return self._send(401, "Unauthorized\n")
        if self.path == "/oauth2/sign_in":
            return self._send(200, (
                '<footer><p>Secured with <a href="https://github.com/oauth2-proxy/oauth2-proxy#oauth2_proxy" '
                f'class="has-text-grey">OAuth2 Proxy</a> version v{version}</p></footer>\n'), "text/html")
        self._send(403, "Forbidden\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
