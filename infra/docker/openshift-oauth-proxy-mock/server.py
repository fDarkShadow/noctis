#!/usr/bin/env python3
"""OpenShift oauth-proxy mock with skip-auth-regex ^/metrics. OAUTHPROXY_MODE: vuln | vuln_redirect (--skip-provider-button) | patched (matches the resolved path) | other (another login page)."""
import os
import posixpath
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OAUTHPROXY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(self.path.split("?")[0])
        if MODE == "patched":
            path = posixpath.normpath(path)
        if path.startswith("/metrics"):
            return self._send(200 if path == "/metrics" else 404, "upstream", "text/plain")
        if MODE == "vuln_redirect":
            self.send_response(302)
            self.send_header("Location", "https://oauth.example/oauth/authorize?redirect_uri=https%3A%2F%2Fapp%2Foauth%2Fcallback")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return None
        button = "Log in" if MODE == "other" else "Log in with OpenShift"
        self._send(403, '<!DOCTYPE html><html><body><button type="submit">%s</button></body></html>' % button)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
