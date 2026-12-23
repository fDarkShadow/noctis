#!/usr/bin/env python3
# SAP Commerce authorization server mock (CVE-2026-58231): OAuth 2.0 client
# credentials grant for the Data Hub Adapter client.
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("SAPCOMMERCE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json;charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, {"error": "not_found"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != "/authorizationserver/oauth/token":
            return self._send(404, {"error": "not_found"})
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        default = form.get("client_id") == "eic" and form.get("client_secret") == "secret"
        # "vuln": default secret kept. "open": grants any secret (catch-all).
        if MODE == "open" or (MODE == "vuln" and default):
            return self._send(200, {"access_token": "0f8fad5b-d9cb-469f-a165-70867728950e",
                                    "token_type": "bearer", "expires_in": 43199, "scope": "basic"})
        self._send(401, {"error": "invalid_client", "error_description": "Bad client credentials"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
