#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: 3.7.14 with the Ingress NGINX provider; patched: 3.7.15; no_provider: 3.7.14 without it; other: no API.
MODE = os.environ.get("TRAEFIK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "other" and self.path == "/api/version":
            v = "3.7.15" if MODE == "patched" else "3.7.14"
            return self._send(200, '{"Version":"%s","Codename":"langres","startDate":"2026-10-01T00:00:00Z"}' % v, "application/json")
        if MODE != "other" and self.path == "/api/overview":
            p = "Docker" if MODE == "no_provider" else "KubernetesIngressNGINX"
            return self._send(200, '{"features":{"tracing":""},"providers":["%s"]}' % p, "application/json")
        self._send(404, "404 page not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
