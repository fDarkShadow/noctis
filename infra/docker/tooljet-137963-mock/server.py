#!/usr/bin/env python3
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: ToolJet keeping the Helm chart signing key. patched: own random key. anyadmin: build answering the
# admin-key message for any token. other: another application answering that message without the ToolJet header.
# subdir: vulnerable instance with SUB_PATH=/tooljet/ (health stays at the root, the other routes move).
# proxied: vulnerable instance published by a proxy under /tooljet only.
MODE = os.environ.get("TOOLJET_MODE", "patched")
PUBLISHED = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc0FkbWluQXBpS2V5QXV0aCI6dHJ1ZX0.JMgerAOgM6eVAmp71iaFwqPoCd-fyeqAmmnYO8G-mBQ"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json", headers=None):
        if isinstance(body, (dict, list)): body = json.dumps(body, separators=(",", ":"))
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items(): self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "proxied":
            if not path.startswith("/tooljet/"):
                return self._send(404, "Not found", "text/plain")
            path = path[len("/tooljet"):]
        elif MODE == "subdir":
            if path.startswith("/tooljet/"):
                path = path[len("/tooljet"):]
                if path == "/api/health":
                    return self._send(200, "<!DOCTYPE html><title>ToolJet</title>", "text/html", {"X-Powered-By": "ToolJet"})
            elif path != "/api/health":
                return self._send(404, {"statusCode": 404}, headers={"X-Powered-By": "ToolJet"})
        powered = {} if MODE == "other" else {"X-Powered-By": "ToolJet"}
        if path == "/api/health":
            self._send(200, {"status": "healthy", "version": "3.21.61-beta-ce"}, headers=powered)
        elif path == "/api/profile":
            cookie = self.headers.get("Cookie", "")
            verified = MODE in ("anyadmin", "other") or (MODE in ("vuln", "subdir", "proxied") and cookie == "tj_auth_token=" + PUBLISHED)
            msg = "Invalid admin API key" if verified else "Unauthorized"
            self._send(401, {"statusCode": 401, "path": "/api/profile", "message": msg}, headers=powered)
        else:
            self._send(404, {"statusCode": 404}, headers=powered)

if __name__ == "__main__":
    serve(Handler, HTTPServer)
