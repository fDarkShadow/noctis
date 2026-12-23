#!/usr/bin/env python3
"""Budibase application service mock: vuln 3.30.6, patched 3.33.4, other = another product serving /version.

BUDIBASE_OIDC=1 activates SSO, BUDIBASE_LITELLM=1 stores a legacy key, BUDIBASE_STATUS_VERSION overrides
the release of /api/system/status."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BUDIBASE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/builder":
            title = "Other App" if MODE == "other" else "Budibase"
            self._send(200, "<!doctype html><html><head><title>%s</title></head></html>" % title, "text/html")
        elif self.path == "/version":
            self._send(200, os.environ.get("BUDIBASE_VERSION") or ("3.33.4" if MODE == "patched" else "3.30.6"))
        elif self.path == "/api/global/configs/public" and MODE != "other":
            config = {"platformUrl": "http://localhost:10000", "google": False,
                      "oidc": os.environ.get("BUDIBASE_OIDC") == "1",
                      "oidcCallbackUrl": "http://localhost:10000/api/global/auth/oidc/callback"}
            # fixed releases list the public fields one by one, so a stored legacy key stays private
            if os.environ.get("BUDIBASE_LITELLM") == "1" and MODE == "vuln":
                config["liteLLM"] = {"keyId": "noctis-mock", "secretKey": "NOCTIS_PLACEHOLDER"}
            self._send(200, json.dumps({"type": "settings", "_id": "config_settings", "config": config}),
                       "application/json")
        elif self.path == "/api/global/configs/public":
            self._send(200, '{"liteLLM": {"secretKey": "x"}}', "application/json")
        elif self.path == "/api/system/status":
            version = os.environ.get("BUDIBASE_STATUS_VERSION") or ("4.0.0" if MODE == "patched" else "3.41.3")
            self._send(200, json.dumps({"health": {"passing": True}, "version": version}), "application/json")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
