#!/usr/bin/env python3
import json, os, re, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("HERMES_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0)))

    def do_GET(self):
        if MODE == "other":
            return self._send(404, "Not found")
        if self.path == "/api/auth/status":
            return self._send(200, json.dumps({
                "auth_enabled": MODE == "password", "logged_in": False, "password_auth_enabled": MODE == "password",
                "passkeys_enabled": False, "passkeys_count": 0, "passkey_feature_flag": True}), "application/json")
        if self.path == "/login":
            v = "v0.51.442" if MODE in ("patched", "patched-open") else "v0.51.441"
            return self._send(200, '<title>Hermes - Sign in</title><script src="static/login.js?v=%s"></script>' % v)
        self._send(404, '{"error":"not found"}', "application/json")

    def do_POST(self):
        self._body()
        if MODE == "other" or self.path != "/api/auth/passkey/register/options":
            return self._send(404, "Not found")
        # "patched" refuses a remote client; "patched-open" mimics a scanner on a private
        # network, which the fixed release still lets bootstrap.
        # "vuln-refused": an old release whose enrollment is blocked (backport, proxy rule).
        if MODE in ("patched", "password", "vuln-refused"):
            return self._send(401, '{"error":"Authentication required"}', "application/json")
        self._send(200, json.dumps({"ok": True, "publicKey": {"challenge": "bm9jdGlz", "rp": {"name": "Hermes WebUI"}}}), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
