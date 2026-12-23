#!/usr/bin/env python3
"""AnsibleForms API (CVE-2026-73969), answers copied from ansibleguy/ansibleforms 6.2.0 / 6.2.1.

ANSIBLEFORMS_MODE: vuln (tokens signed with the public default secret accepted), patched (refused),
open (any request gets a profile, not a bypass to report), other (another product).
"""
import base64
import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ANSIBLEFORMS_MODE", "patched")
SECRET = b"j6fz%Q9S2YJC?x|u"


def b64(data):
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _user(self):
        parts = self.headers.get("Authorization", "").removeprefix("Bearer ").split(".")
        if len(parts) != 3:
            return None
        sig = hmac.new(SECRET, (parts[0] + "." + parts[1]).encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(sig, b64(parts[2])):
            return None
        return json.loads(b64(parts[1]))["user"]

    def do_GET(self):
        if MODE == "other":
            self._send(404, "Not found", "text/plain")
        elif self.path == "/api/v2/version":
            version = "6.2.1" if MODE == "patched" else "6.2.0"
            self._send(200, json.dumps({"version": version, "server": {"gitSha": "dev", "dirty": False, "buildTime": None}},
                                       separators=(",", ":")))
        elif self.path == "/api/v2/profile":
            user = self._user()
            if MODE == "open":
                user = {"username": "noctis_probe", "roles": [], "options": {}}
            if user is not None and MODE != "patched":
                self._send(200, json.dumps(user, separators=(",", ":")))
            else:
                self._send(401, "Unauthorized", "text/plain; charset=utf-8")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
