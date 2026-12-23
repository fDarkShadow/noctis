#!/usr/bin/env python3
# Mock for light-4j CVE-2026-113682: basic auth delegated to LDAP, user "jdoe" allowed on
# /v1/address only. LIGHT4J_MODE: vuln (2.3.7) | patched (2.4.0) | open (no auth: every
# request passes) | info (basic auth handler on /server/info only, "/" undefined).
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LIGHT4J_MODE", "patched")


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

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")))

    def _err(self, code, name, desc):
        self._json(401, {"statusCode": 401, "code": code, "message": name, "description": desc, "severity": "ERROR"})

    def do_GET(self):
        if MODE == "open":
            self._json(200, {"status": "ok"})
            return
        if MODE == "info" and self.path != "/server/info":
            self._json(404, {"statusCode": 404, "code": "ERR10048"})
            return
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Basic "):
            self._err("ERR10002", "MISSING_AUTH_TOKEN", "No Authorization header or the token is not bearer type")
            return
        user, _, password = base64.b64decode(auth[6:]).decode("utf-8", "replace").partition(":")
        if user != "jdoe" or password or MODE == "patched":
            self._err("ERR10047", "INVALID_USERNAME_OR_PASSWORD", "Invalid username or password for basic authentication")
        elif not self.path.startswith("/v1/address"):
            self._err("ERR10071", "NOT_AUTHORIZED_REQUEST_PATH",
                      "The request path %s is not authorized for user %s." % (self.path, user))
        else:
            self._json(200, {"address": "ok"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
