#!/usr/bin/env python3
"""Cloud Foundry Log Cache cf-auth-proxy mock (CVE-2026-40964).

CFAP_MODE=vuln     log-cache 3.2.6: an unsigned HS256 token naming the RSA key id CFAP_KID is accepted
CFAP_MODE=patched  log-cache 3.2.7: the same token is refused (404, like the real proxy)
CFAP_VERSION overrides the version of /api/v1/info. GET /token_keys answers only with Host "uaa.*"
(the router in front of a real foundation sends it to UAA).
"""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("CFAP_MODE", "patched") == "vuln"
VERSION = os.environ.get("CFAP_VERSION", "3.2.6" if VULN else "3.2.7")
KID = os.environ.get("CFAP_KID", "key-1")


def decode(part):
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def forged_accepted(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return False
        try:
            head, payload, signature = auth[7:].split(".")
            h, p = decode(head), decode(payload)
        except (ValueError, KeyError):
            return False
        return (VULN and h.get("alg") == "HS256" and h.get("kid") == KID and signature == ""
                and "logs.admin" in p.get("scope", []))

    def do_GET(self):
        if self.path == "/api/v1/info":
            self._send(200, ('{"version":"%s","vm_uptime":"4821"}\n' % VERSION).encode())
        elif self.path == "/api/v1/meta" and self.forged_accepted():
            self._send(200, b'{"meta":{"doppler":{"count":"120"}}}\n')
        elif self.path == "/token_keys" and self.headers.get("Host", "").startswith("uaa."):
            self._send(200, json.dumps({"keys": [{"kid": KID, "alg": "RS256", "value": "mock"}]}).encode())
        else:
            self._send(404)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
