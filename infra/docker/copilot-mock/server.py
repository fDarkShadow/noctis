#!/usr/bin/env python3
# SOCFortress CoPilot mock: verifies HS256 tokens on /api/auth/users.
# COPILOT_MODE=vuln accepts the public fallback secret, vuln_scheduler only has the scheduler account,
# patched uses a private secret, noauth serves the list to everyone, noverify accepts any token.
import base64, hashlib, hmac, json, os, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("COPILOT_MODE", "patched")
PUBLIC = b"bL4unrkoxtFs1MT6A7Ns2yMLkduyuqrkTxDV9CjlbNc="
SECRET = PUBLIC if MODE.startswith("vuln") else os.urandom(32)
ACCOUNTS = ["scheduler"] if MODE == "vuln_scheduler" else ["admin", "scheduler"]
USERS = {"users": [{"id": 1, "username": "admin", "email": "admin@example.org", "role_name": "admin"}],
         "message": "Users retrieved successfully", "success": True}


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/api/auth/users":
            return self._send(404, {"detail": "Not Found"})
        if MODE == "noauth":
            return self._send(200, USERS)
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return self._send(401, {"success": False, "message": "Not authenticated"})
        if MODE == "noverify":
            return self._send(200, USERS)
        try:
            h, p, s = auth[7:].split(".")
            good = hmac.compare_digest(hmac.new(SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest(), b64d(s))
            claims = json.loads(b64d(p))
            good = good and claims["exp"] > time.time() and claims["sub"] in ACCOUNTS and "admin" in claims["scopes"]
        except Exception:
            good = False
        if good:
            return self._send(200, USERS)
        return self._send(401, {"success": False, "message": "Invalid token"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
