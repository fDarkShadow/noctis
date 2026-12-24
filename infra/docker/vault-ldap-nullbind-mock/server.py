#!/usr/bin/env python3
"""Vault health and LDAP login, as Vault 1.20 answers an empty password.

Modes: vuln (deny_null_bind=false), patched (true), unmounted, ldapdown, echo (catch-all server)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VAULT_MODE", "patched")
DENY = "password cannot be of zero length when passwordless binds are being denied"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            self._send(500, {"errors": ["invalid credentials"]})
        elif self.path.startswith("/v1/sys/health"):
            self._send(200, {"initialized": True, "sealed": False, "standby": False,
                             "version": "1.20.4", "cluster_name": "vault-cluster-noctis"})
        else:
            self._send(404, {"errors": []})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "echo":
            self._send(500, {"errors": ["invalid credentials"]})
        elif not self.path.startswith("/v1/auth/ldap/login/") or MODE == "unmounted":
            self._send(403, {"errors": ["permission denied"]})
        elif MODE == "patched":
            self._send(500, {"errors": [DENY]})
        elif MODE == "ldapdown":
            self._send(500, {"errors": ["ldap.(Client).Authenticate: failed to connect: LDAP Result Code 200"]})
        else:
            self._send(400, {"errors": ["invalid credentials"]})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
