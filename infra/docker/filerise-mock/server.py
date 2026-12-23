#!/usr/bin/env python3
"""FileRise mock: siteConfig, js/version.js, the /uploads access control and the shared folder upload signature check.

FILERISE_MODE     vuln | patched
FILERISE_VERSION  version announced by js/version.js
FILERISE_KEY      tokens key; defaults to the built-in key in vuln mode and to a random-looking one in patched mode
FILERISE_TRASH    "1": /uploads/trash/trash.json exists
FILERISE_AUTH_BYPASS "1": proxy-header login enabled (vuln mode trusts X-Remote-User from anyone)
"""
import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("FILERISE_MODE", "patched") == "vuln"
VERSION = os.environ.get("FILERISE_VERSION", "3.2.4" if VULN else "3.9.1")
KEY = os.environ.get("FILERISE_KEY", "default_please_change_this_key" if VULN else "0b1f4c9e7d2a4f86a1c35e9d8b7f6a50")
TRASH = os.environ.get("FILERISE_TRASH", "0") == "1"
AUTH_BYPASS = os.environ.get("FILERISE_AUTH_BYPASS", "0") == "1"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/api/siteConfig.php":
            self._json(200, {"header_title": "FileRise", "loginOptions": {"disableFormLogin": False}})
        elif path == "/api/auth/checkAuth.php":
            user = self.headers.get("X-Remote-User")
            if VULN and AUTH_BYPASS and user:
                self._json(200, {"authenticated": True, "isAdmin": False, "username": user})
            else:
                self._json(200, {"authenticated": False})
        elif path == "/js/version.js":
            self._send(200, "window.APP_VERSION = 'v%s';\n" % VERSION, "application/javascript")
        elif path.startswith("/uploads/"):
            if not VULN:
                self._send(403, "Forbidden")
            elif TRASH and path == "/uploads/trash/trash.json":
                self._send(200, "[]", "application/json")
            else:
                self._send(404, "Not Found")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if urlsplit(self.path).path != "/api/folder/uploadToSharedFolder.php":
            self._send(404, "Not Found")
            return
        token = form.get("token", [""])[0]
        seed = "|".join([token, form.get("path", [""])[0], form.get("pass", [""])[0]])
        expected = hmac.new(KEY.encode(), seed.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, form.get("share_upload_token", [""])[0]):
            self._json(403, {"error": "Upload token missing or invalid."})
        elif tuple(int(x) for x in VERSION.split(".")[:2]) >= (3, 8):
            self._json(403, {"error": "Share link not found."})
        else:
            self._json(400, {"error": "No file was uploaded."})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
