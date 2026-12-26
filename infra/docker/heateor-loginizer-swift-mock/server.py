#!/usr/bin/env python3
# WordPress mock for the CVE-2024 lot 4085 tests. LOT4085_MODE: vuln, patched, other (another product),
# old (Loginizer release without social login), noajax (vulnerable readmes, admin-ajax refused), catchall (every admin-ajax call returns the links export,
# fixed Swift readme).
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("LOT4085_MODE", "patched")
FIXED = MODE == "patched"

PLUGINS = {
    "heateor-social-login": ("Heateor Social Login WordPress", "1.1.36" if FIXED else "1.1.35"),
    "loginizer": ("Loginizer", "1.9.3" if FIXED else "1.9.2"),
    "miniorange-login-with-eve-online-google-facebook": (
        "OAuth Single Sign On - SSO (OAuth Client)", "6.26.4" if FIXED else "6.26.3"),
}
SWIFT = "swift-performance-lite"
OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n\t\t<title>Links for Mock</title>\n'
        '\t\t<!-- generator="WordPress/6.6.2" -->\n\t</head>\n\t<body>\n</body>\n</opml>\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = self.path.split("?")[0].split("/")
        if len(parts) == 5 and parts[1:3] == ["wp-content", "plugins"] and parts[4] == "readme.txt":
            slug = parts[3]
            if MODE == "other":
                return self._send(200, "=== Some Other Plugin ===\nStable tag: 1.0.0\n")
            if MODE == "catchall":
                if slug != SWIFT:
                    return self._send(200, "welcome")
                # A fixed Swift readme: only the control request can clear this host.
                return self._send(200, "=== Swift Performance Lite ===\n\n== Changelog ==\n2.3.7.2 - 03/12/2024\n")
            if MODE == "old" and slug == "loginizer":
                return self._send(200, "=== Loginizer ===\nStable tag: 1.8.6\n")
            if slug in PLUGINS:
                name, version = PLUGINS[slug]
                return self._send(200, f"=== {name} ===\nContributors: mock\nStable tag: {version}\n")
            if slug == SWIFT:
                newest = "2.3.7.2 - 03/12/2024\n[FIX] Improve security\n\n" if FIXED else ""
                return self._send(200, "=== Swift Performance Lite ===\nContributors: mock\n\n== Changelog ==\n"
                                  + newest + "2.3.7.1 - 06/08/2024\n[FIX] Minor bugfixes\n")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if self.path != "/wp-admin/admin-ajax.php" or MODE in ("noajax", "other"):
            return self._send(403, "Forbidden")
        if MODE == "catchall":
            return self._send(200, OPML, "text/xml; charset=UTF-8")
        if form.get("action") != ["swift_performance_ajaxify"]:
            return self._send(400, "0")
        try:
            data = json.loads(base64.b64decode(form["data"][0]))
            kind, name = data[0], data[2]
        except (KeyError, ValueError, IndexError):
            return self._send(200, "")
        if kind == "template-part" and not FIXED and name == "../../../wp-links-opml":
            return self._send(200, OPML, "text/xml; charset=UTF-8")
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
