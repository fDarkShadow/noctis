#!/usr/bin/env python3
# Burst Statistics (MainWP bypass) mock.
# BURST_MODE: vuln (3.4.1.1, admin login "admin"), vuln_slug (login only in the public user list, under /wordpress),
# vuln_apppass (application passwords in use: refusals say incorrect_password), vuln_unknown (affected version, no guessable user), patched (3.4.2), open (serves users/me to anyone), other (not Burst).
import base64, json, os
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BURST_MODE", "patched")
PREFIX = "/wordpress" if MODE == "vuln_slug" else ""
ADMIN = {"vuln": "admin", "vuln_apppass": "admin", "vuln_slug": "siteboss", "vuln_unknown": "hidden"}.get(MODE)
VERSION = "3.4.2" if MODE == "patched" else "3.4.1.1"
README = "=== Burst Statistics - Privacy-Friendly Analytics for WordPress ===\nStable tag: %s\n" % VERSION


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == PREFIX + "/wp-content/plugins/burst-statistics/readme.txt" and MODE != "other":
            return self._send(200, README, "text/plain")
        route = parse_qs(u.query).get("rest_route", [""])[0]
        if u.path != PREFIX + "/":
            return self._send(404, "Not found", "text/plain")
        if route == "/wp/v2/users":
            slug = ADMIN if MODE == "vuln_slug" else "editor"
            return self._send(200, [{"id": 1, "name": slug, "slug": slug}])
        if route == "/wp/v2/users/me":
            if MODE == "open":
                return self._send(200, {"id": 1, "name": "admin", "slug": "admin"})
            auth = self.headers.get("Authorization", "")
            if ADMIN and auth.startswith("Basic ") and self.headers.get("X-BurstMainWP") == "1":
                user = base64.b64decode(auth[6:]).decode("utf-8", "replace").split(":", 1)[0]
                if user == ADMIN:
                    return self._send(200, {"id": 1, "name": user, "slug": user})
            code = "incorrect_password" if MODE == "vuln_apppass" else "rest_not_logged_in"
            return self._send(401, {"code": code, "message": "You are not currently logged in.", "data": {"status": 401}})
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
