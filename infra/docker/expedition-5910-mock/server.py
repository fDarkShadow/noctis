#!/usr/bin/env python3
"""Palo Alto Expedition mock — CVE-2024-5910 (restoreAdmin.php without auth,
fixed in 1.2.92) plus the authenticated version API the feed reads.

  POST /bin/Auth.php  action=get&type=login_users&user=…&password=…
       → {"success":true,"csrfToken":"…"} + Set-Cookie PHPSESSID on success
  GET  /bin/MTSettings/settings.php?param=versions  (cookie + Csrftoken header)
       → {"success":true,"msg":{"Expedition":"<version>",…}}
  GET  /OS/startup/restore/restoreAdmin.php
       → vuln: resets the admin password (counted in /noctis-mock/resets);
         patched: 403. The feed must never request it.

Modes (EXPEDITION_MODE): vuln = 1.2.91, patched = 1.2.92.
Accepted login: EXPEDITION_USER / EXPEDITION_PASSWORD (defaults below; the
default password holds & + = % so the feed's form encoding is exercised).
"""
import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("EXPEDITION_MODE", "patched") == "vuln"
VERSION = os.environ.get("EXPEDITION_VERSION") or ("1.2.91" if VULN_MODE else "1.2.92")
USER = os.environ.get("EXPEDITION_USER", "noctis")
PASSWORD = os.environ.get("EXPEDITION_PASSWORD", "N0ctis&p+w=%x")

RESET_BODY = b"Admin user found\nAdmin password restored to:    'paloalto'\nOperation completed"

SESSIONS = {}   # session id -> csrf token
RESETS = [0]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        if path == "/OS/startup/restore/restoreAdmin.php":
            if VULN_MODE:
                RESETS[0] += 1
                self._send(200, RESET_BODY, "text/plain")
            else:
                self._send(403, b"Access denied", "text/plain")
        elif path == "/noctis-mock/resets":
            self._send(200, str(RESETS[0]), "text/plain")
        elif path == "/bin/MTSettings/settings.php":
            sid = ""
            for c in self.headers.get("Cookie", "").split(";"):
                k, _, v = c.strip().partition("=")
                if k == "PHPSESSID":
                    sid = v
            tok = self.headers.get("Csrftoken", "")
            if sid not in SESSIONS or SESSIONS[sid] != tok:
                self._send(200, json.dumps({"success": False, "msg": "Session expired"}))
                return
            if parse_qs(parts.query).get("param") == ["versions"]:
                self._send(200, json.dumps({"success": True, "msg": {
                    "Expedition": VERSION, "Best Practices": "1.0.4", "PHP": "7.0.33"}}))
            else:
                self._send(200, json.dumps({"success": False}))
        elif path in ("/", "/index.html"):
            self._send(200, "<html><head><title>Expedition</title></head><body></body></html>", "text/html")
        else:
            self._send(404, b"Not found", "text/plain")

    def do_POST(self):
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
        if path != "/bin/Auth.php":
            self._send(404, b"Not found", "text/plain")
            return
        p = parse_qs(raw, keep_blank_values=True)
        if (p.get("action") == ["get"] and p.get("type") == ["login_users"]
                and p.get("user") == [USER] and p.get("password") == [PASSWORD]):
            sid = secrets.token_hex(13)
            tok = secrets.token_hex(16)
            SESSIONS[sid] = tok
            self._send(200, json.dumps({"success": True, "csrfToken": tok}),
                       headers=[("Set-Cookie", "PHPSESSID=%s; path=/" % sid)])
        else:
            self._send(200, json.dumps({"success": False, "msg": "Invalid credentials"}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
