#!/usr/bin/env python3
"""Okapi gateway with mod-login: vuln accepts the FOLIO_USER system user (password = name), patched has a secret password,
catchall answers every login with a token, plain is not FOLIO."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FOLIO_MODE", "patched")
TENANT = os.environ.get("FOLIO_TENANT", "diku")
USER = os.environ.get("FOLIO_USER", "data-export-system-user")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "plain" and self.path == "/_/proxy/tenants":
            self._send(200, json.dumps([{"id": "supertenant"}, {"id": TENANT, "name": "Library"}]))
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "plain" or self.path not in ("/authn/login", "/authn/login-with-expiry"):
            return self._send(404, "Not found", "text/plain")
        expiry = self.path.endswith("expiry")
        if MODE == "vuln_expiry" and not expiry:
            return self._send(404, "No suitable module found for path /authn/login", "text/plain")
        tenant = self.headers.get("X-Okapi-Tenant", "")
        if tenant != TENANT:
            return self._send(400, "No such Tenant " + tenant, "text/plain")
        try:
            creds = json.loads(raw)
            user, password = creds["username"], creds["password"]
        except (ValueError, KeyError, TypeError):
            return self._send(400, "Invalid JSON", "text/plain")
        if MODE != "catchall":
            if user != USER:
                return self._send(422, json.dumps({"errors": [{"code": "username.incorrect"}]}))
            if MODE == "patched" or password != USER:
                return self._send(422, json.dumps({"errors": [{"code": "password.incorrect"}]}))
        if expiry:
            return self._send(201, '{"accessTokenExpiration":"2030-01-01T00:00:00Z"}')
        self._send(201, "{}", headers=(("x-okapi-token", "mock.token.value"),))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
