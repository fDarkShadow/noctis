#!/usr/bin/env python3
"""WordPress mock for the SEOPress, Lifeline Donation and Where I Was plugins.

MOCK_PRODUCT  seopress | lifeline | wiw
MOCK_STATE    vuln | patched
MOCK_MODE     "" | noactive (vulnerable release, active route blocked) | other (unrelated site)
              | accept_all (every REST write answers success)
              | older (SEOPress 6.7.1, before the flaw appeared)
MOCK_DIR      directory WordPress is served from (e.g. /blog)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "seopress")
VULN = os.environ.get("MOCK_STATE", "patched") == "vuln"
MODE = os.environ.get("MOCK_MODE", "")
DIR = os.environ.get("MOCK_DIR", "")

READMES = {
    "seopress": ("wp-seopress", "=== SEOPress - On-site SEO ===", "7.8", "7.9"),
    "lifeline": ("lifeline-donation", "=== Lifeline Donation ===", "1.2.6", "1.2.7"),
    "wiw": ("where-i-was-where-i-will-be",
            "=== Plugin Name ===\nA Plugin that use Google Maps to show where you was and where you will be!",
            "1.1.1", "1.1.2"),
}
INCLUDE = "/wp-content/plugins/where-i-was-where-i-will-be/system/include/include_user.php"
STREAM = "php://filter/convert.iconv.UTF8.CSISO2022KR|convert.base64-encode|convert.base64-encode/resource=php://temp"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def _route(self):
        parts = urlsplit(self.path)
        if not parts.path.startswith(DIR + "/"):
            return "", ""
        return parts.path[len(DIR):], parse_qs(parts.query).get("rest_route", [""])[0]

    def do_GET(self):
        path, route = self._route()
        if MODE == "other":
            return self._send(200, "<html><body>Welcome</body></html>", "text/html")
        slug, header, old, new = READMES[PRODUCT]
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            version = "6.7.1" if MODE == "older" else old if VULN else new
            return self._send(200, f"{header}\nStable tag: {version}\n")
        if PRODUCT == "seopress" and route == "/wp/v2/users":
            return self._send(200, '[{"id":2,"name":"Editor","slug":"editor"}]', "application/json")
        self._send(404, "Not found")

    def do_PUT(self):
        self._body()
        _, route = self._route()
        if MODE == "accept_all":
            return self._send(200, '{"code":"success"}', "application/json")
        if PRODUCT != "seopress" or MODE == "other" or route != "/seopress/v1/posts/0/title-description-metas":
            return self._send(404, "Not found")
        auth = self.headers.get("Authorization", "")
        user = base64.b64decode(auth[6:] or "").decode("latin-1").split(":")[0] if auth.startswith("Basic ") else ""
        if VULN and MODE != "noactive" and user == "editor" and MODE != "older":
            return self._send(200, '{"code":"success"}', "application/json")
        self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.",'
                        '"data":{"status":401}}', "application/json")

    def do_POST(self):
        body = self._body()
        path, _ = self._route()
        if PRODUCT != "wiw" or MODE in ("other", "noactive") or path != INCLUDE:
            return self._send(404, "Not found")
        stream = parse_qs(body).get("WIW_HEADER", [""])[0]
        if VULN and stream == STREAM:
            return self._send(200, "R3lRcFF3PT0=", "text/html")
        self._send(200, "", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
