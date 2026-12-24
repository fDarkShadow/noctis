#!/usr/bin/env python3
"""WordPress endpoints for CVE-2025-67996, -67997, -68541, -68860 and -68869.

PRODUCT: nestin, travelicious, ippsum (theme style.css), mobile-builder or lazytasks.
MODE: vuln, or patched (first fixed theme version; plugin removed for Mobile Builder;
protected route for LazyTasks). PREFIX: WordPress subdirectory. OTHER: another theme under
the same path. SECRET: Mobile Builder site with its own signing key. OPEN: a server that
answers the profile to any token.
"""
import base64
import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

# slug: (Theme Name header, last affected version, first version outside the range)
THEMES = {
    "nestin": ("Nestin", "1.2.5", "1.2.6"),
    "travelicious": ("Travelicious", "1.6.6", "1.6.7"),
    "ippsum": ("Ippsum", "1.2.0", "1.2.1"),
}
PRODUCT = os.environ.get("PRODUCT", "nestin")
VULN = os.environ.get("MODE") == "vuln"
PREFIX = os.environ.get("PREFIX", "")
HOME = "http://wp.example"


def token_ok(header):
    if os.environ.get("OPEN"):
        return True
    try:
        head, body, sig = header.removeprefix("Bearer ").split(".")
        key = b"site-own-key" if os.environ.get("SECRET") else b"example_key"
        want = hmac.new(key, f"{head}.{body}".encode(), hashlib.sha256).digest()
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        return (hmac.compare_digest(base64.urlsafe_b64encode(want).rstrip(b"=").decode(), sig)
                and claims["iss"] == HOME and claims["data"]["user_id"] == 1)
    except (ValueError, KeyError, TypeError):
        return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, obj):
        # PHP's json_encode escapes slashes.
        self._send(code, json.dumps(obj, separators=(",", ":")).replace("/", "\\/"))

    def _not_found(self):
        self._send(404, "Not found", "text/plain")

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if PRODUCT in THEMES:
            name, affected, fixed = THEMES[PRODUCT]
            if os.environ.get("OTHER"):
                name = "Bookstore"
            if url.path == f"{PREFIX}/wp-content/themes/{PRODUCT}/style.css":
                version = affected if VULN else fixed
                return self._send(200, f"/*\nTheme Name: {name}\nVersion: {version}\n*/\n", "text/css")
        elif PRODUCT == "mobile-builder" and url.path == f"{PREFIX}/":
            plugin = VULN
            if route == "/":
                namespaces = ["oembed/1.0"] + (["mobile-builder/v1"] if plugin else []) + ["wp/v2"]
                return self._json(200, {"name": "Shop", "url": HOME, "home": HOME, "namespaces": namespaces})
            if route == "/wp/v2/users/me":
                # The plugin reads the token only when the request URI names its REST prefix.
                if plugin and "wp-json/wp/" in self.path and token_ok(self.headers.get("Authorization", "")):
                    return self._json(200, {"id": 1, "name": "admin", "slug": "admin"})
                return self._json(401, {"code": "rest_not_logged_in",
                                        "message": "You are not currently logged in.", "data": {"status": 401}})
        self._not_found()

    def do_POST(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if (PRODUCT == "lazytasks" and url.path == f"{PREFIX}/"
                and route.startswith("/lazytasks/api/v1/users/edit/")):
            if VULN:
                return self._json(400, {"code": 400, "message": "Username field 'username' is required.",
                                        "data": {"status": 400}})
            return self._json(403, {"code": "jwt_auth_no_auth_header",
                                    "message": "Authorization header not found.", "data": {"status": 403}})
        self._not_found()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
