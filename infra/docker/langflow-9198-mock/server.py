#!/usr/bin/env python3
"""Langflow mock (CVE-2026-9198, 9202, 8505). MOCK_MODE:
vuln (1.10.0, automatic login, webhook authentication off), patched (1.10.1), legacy (1.9.0),
webhookauth (1.10.0, webhook authentication on), nologin (1.10.0, automatic login off),
multiuser (1.10.1, open sign up), other (not Langflow)."""
import os
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, data):
        self._send(code, json.dumps(data, separators=(",", ":")))

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

    def do_GET(self):
        if self.path == "/api/v1/version":
            version = {"patched": "1.10.1", "multiuser": "1.10.1", "legacy": "1.9.0"}.get(MODE, "1.10.0")
            package = "Other" if MODE == "other" else "Langflow"
            return self._json(200, {"version": version, "main_version": version, "package": package})
        if self.path == "/api/v1/auto_login":
            if MODE == "nologin":
                return self._json(403, {"detail": {"message": "Auto login is disabled"}})
            return self._json(200, {"access_token": "eyJh.eyJz.c2ln", "refresh_token": None, "token_type": "bearer"})
        self._json(404, {"detail": "Not Found"})

    def do_POST(self):
        body = self._body()
        if self.path == "/api/v1/validate/code":
            if MODE == "nologin" or self.headers.get("Authorization") != "Bearer eyJh.eyJz.c2ln":
                return self._json(403, {"detail": "No authentication credentials provided"})
            errors = []
            m = re.search(r"str\((\d+)\+(\d+)\)", body)
            if m and MODE not in ("patched", "multiuser"):
                errors = ["NOCTIS%d" % (int(m.group(1)) + int(m.group(2)))]
            return self._json(200, {"imports": {"errors": []}, "function": {"errors": errors}})
        if self.path == "/api/v1/users/":
            if MODE == "patched":
                return self._json(403, {"detail": "Public user registration is disabled."})
            try:
                json.loads(body)["username"].encode("utf-8")
            except UnicodeEncodeError as exc:
                return self._json(500, {"message": str(exc)})
            except (ValueError, KeyError):
                return self._json(422, {"detail": []})
            return self._json(400, {"detail": "This username is unavailable."})
        m = re.match(r"^/api/v1/webhook/([^/?]+)$", self.path)
        if m:
            if MODE in ("patched", "webhookauth", "multiuser"):
                return self._json(403, {"detail": "API key required when webhook authentication is enabled"})
            return self._json(404, {"detail": "Flow identifier %s not found" % m.group(1)})
        self._json(404, {"detail": "Not Found"})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
