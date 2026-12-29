#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected releases; patched: fixed releases and their refusals; subdir: vuln under /blog; plain: affected
# readmes only (no endpoint answers); other: other products' readmes; catchall: every path answered with the
# success replies, whatever the request; wildcard: affected readmes, then the same replies for every other path.
MODE = os.environ.get("LOT6306_MODE", "patched")
FIXED = MODE == "patched"
PLUGINS = "/wp-content/plugins/"
# slug: (readme file, title, contributor, affected release, later release)
README = {
    "mf-plus-wpml": ("readme.txt", "MF Plus WPML", "Gnuget, hunk", "1.1", "1.2"),
    "ultimate-push-notifications": (
        "readme.txt", "Ultimate Push Notifications ( Mobile / Desktop )", "CodeSolz, m.tuhin", "1.3.0", "1.6.2"),
    "breeze-checkout": ("readme.txt", "Breeze Checkout", "breezemohit", "1.4.0", "1.4.1"),
    "internal-linking-of-related-contents": (
        "README.txt", "Internal Linking of Related Contents", "alexvtn", "1.1.8", "1.1.9"),
    "customizer-login-page": (
        "readme.txt", "Login Page Customizer - Customizer Login Page, Admin Page, Custom Design",
        "awordpresslife", "2.1.1", "2.1.2"),
}
RESET = PLUGINS + "customizer-login-page/handle_advance_build.php"
NOT_FOUND = b'{"message":"Customer not found"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _export(self):
        self._send(200, "a:0:{}", "text/plain;charset=UTF-8",
                   [("Content-Disposition", 'attachment; filename="ilrc_backup.dat"')])

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if MODE == "subdir":
            if not path.startswith("/blog/"):
                return self._send(404, "Not found")
            path = path[len("/blog"):]
        parts = path[len(PLUGINS):].split("/") if path.startswith(PLUGINS) else []
        entry = README.get(parts[0]) if len(parts) == 2 else None
        if entry and parts[1].lower() == "readme.txt":
            if MODE == "other":
                return self._send(200, "=== Another Plugin ===\nContributors: someone\nStable tag: 1.0\n", "text/plain")
            if parts[1] == entry[0] and MODE != "catchall":
                text = "=== %s ===\nContributors: %s\nStable tag: %s\n" % (
                    entry[1], entry[2], entry[4] if FIXED else entry[3])
                return self._send(200, text, "text/plain; charset=UTF-8")
        route = query.get("rest_route", [""])[0]
        if MODE in ("catchall", "wildcard"):
            if "email" in query:
                return self._send(404, NOT_FOUND, "application/json")
            if "action" in query:
                return self._export()
            return self._send(200, "")
        if MODE in ("vuln", "subdir", "other"):
            if route == "/custom/v1/customer":
                return self._send(404, NOT_FOUND, "application/json")
            if path == "/wp-admin/admin-post.php" and query.get("action") == ["ilrc_backup_download"] and MODE != "other":
                return self._export()
            if path == RESET:
                return self._send(200, "")
        if FIXED:
            if path == "/wp-admin/admin-post.php":
                return self._send(200, "")
            if path == RESET:
                return self._send(500, "")
        if route:
            return self._send(404, '{"code":"rest_no_route","data":{"status":404}}', "application/json")
        return self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
