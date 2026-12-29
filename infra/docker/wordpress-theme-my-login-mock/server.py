#!/usr/bin/env python3
"""WordPress + Theme My Login mock: plugin readme, home page asset and admin-post.php.

TML_VERSION overrides the release (CVE-2025-60098); releases from 7.1.13 refuse the licence request.
MOCK_VARIANT: "" | other (another plugin) | inactive (readme only) | filtered (the licence request is refused)
              | redirected (the licence request gets a 301) | rewritten (asset ?ver= is the WordPress version)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("TML_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
JSON = "application/json"
VERSION = os.environ.get("TML_VERSION", "")
ERROR_PAGE = '<!DOCTYPE html><html><body id="error-page"><div class="wp-die-message">The link you followed has expired.</div></body></html>'


def release():
    return VERSION or ("7.2.1" if VULN else "7.2.2")


def protected():
    return VARIANT == "filtered" or tuple(int(x) for x in release().split(".")) >= (7, 1, 13)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path == "/" and VERSION and VARIANT in ("", "filtered", "redirected", "rewritten"):
            ver = "6.8.2" if VARIANT == "rewritten" else VERSION
            meta = "<meta name='generator' content='WordPress 6.8.2'>"
            return self._send(200, f"<html><head>{meta}<link href='/wp-content/plugins/theme-my-login/assets/styles/theme-my-login.min.css?ver={ver}'></head></html>")
        if self.path == "/wp-admin/admin-post.php" and self.command == "POST" and VARIANT == "redirected":
            self.send_response(301)
            self.send_header("Location", "/wp-admin/admin-post.php")
            self.send_header("Content-Length", "0")
            return self.end_headers()
        if self.path == "/wp-admin/admin-post.php" and self.command == "GET":
            return self._send(200, "")
        if self.path == "/wp-admin/admin-post.php" and self.command == "POST" and VERSION:
            if VARIANT in ("", "filtered") and "option_page=theme-my-login-licenses" in data and protected():
                return self._send(403, ERROR_PAGE)
            return self._send(200, "")
        if self.path == "/wp-content/plugins/theme-my-login/readme.txt":
            title = "Another Plugin" if VARIANT == "other" else "Theme My Login"
            version = release()
            return self._send(200, f"=== {title} ===\nStable tag: trunk\n\n== Changelog ==\n\n= {version} =\n* Release\n", "text/plain")
        self._send(404, "Not found")

    do_GET = do_POST = do_PUT = _handle


if __name__ == "__main__":
    serve(Handler, HTTPServer)
