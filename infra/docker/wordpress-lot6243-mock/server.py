#!/usr/bin/env python3
"""WordPress mock for the lot 6243 tests (CVE-2025-62020, 62031, 62036, 62040, 62041).

MOCK_PRODUCT: vodi, yop, tagdiv, togo or thegem. MOCK_MODE: vuln, patched or other (another product under the same
path). yop also has blocked (action refused, readme served) and echo (catch-all reflecting the query).
thegem also has assets / assets_fixed (no style.css, theme stylesheets on the home page) and wpver (only WordPress version numbers).
MOCK_PREFIX puts the site in a sub-directory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "vodi")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
FIXED = MODE == "patched"


def style(name, version, author):
    return f"/*\nTheme Name: {name}\nAuthor: {author}\nVersion: {version}\n*/\n"


def readme(title, version):
    return f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* Release.\n"


def files():
    other = MODE == "other"
    if PRODUCT == "vodi":
        version = "1.5.12" if FIXED else "1.5.11"
        body = f"=== Plugin Name ===\nPlugin Name: {'Another Plugin' if other else 'Vod Infomaniak'}\nStable tag: {version}\n"
        return {"/wp-content/plugins/vod-infomaniak/readme.txt": body}
    if PRODUCT == "yop":
        title = "Another Plugin" if other else "YOP Poll"
        return {"/wp-content/plugins/yop-poll/readme.txt": readme(title, "6.5.38" if FIXED else "6.5.37")}
    if PRODUCT == "tagdiv":
        script = "" if other else f'<script src="{PREFIX}/wp-content/plugins/td-composer/legacy/js.js"></script>'
        return {
            "/": f"<!DOCTYPE html><html><head>{script}</head><body></body></html>",
            "/wp-content/themes/Newspaper/style.css": style("Newspaper", "12.7.3" if FIXED else "12.7.2", "tagDiv"),
        }
    if PRODUCT == "togo":
        css = style("Togo Child Care" if other else "Togo", "1.0.4" if FIXED else "1.0.3", "Uxper")
        return {"/wp-content/themes/togo/style.css": css}
    version = "5.10.5.2" if FIXED else "5.10.5.1"
    if MODE in ("assets", "assets_fixed", "wpver"):
        ver = {"assets": version, "assets_fixed": "5.10.5.2", "wpver": "5.9.3"}[MODE]
        link = f'<link href="{PREFIX}/wp-content/themes/thegem-elementor/css/thegem-grid.css?ver={ver}">'
        return {"/": f"<!DOCTYPE html><html><head>{link}</head><body></body></html>"}
    name = "Another Theme" if other else "TheGem (Elementor)"
    return {"/wp-content/themes/thegem-elementor/style.css": style(name, version, "CodexThemes")}


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, f"<html><body>/wp-content/ {url.query} {parse_qs(url.query)}</body></html>")
            return
        if not url.path.startswith(PREFIX + "/"):
            self._send(404, "Not found")
            return
        path = url.path[len(PREFIX):]
        if PRODUCT == "yop" and path == "/wp-admin/admin-ajax.php":
            self._vote(parse_qs(url.query))
            return
        pages = files()
        if PRODUCT == "yop":
            pages["/"] = '<html><head><link href="/wp-content/themes/x/style.css"></head></html>'
        if path in pages:
            self._send(200, pages[path], "text/css" if path.endswith(".css") else "text/html; charset=UTF-8")
        else:
            self._send(404, "Not found")

    def _vote(self, query):
        poll = query.get("poll_id", [""])[0]
        if MODE == "blocked":
            self._send(403, "Forbidden")
        elif MODE == "other":
            self._send(400, "0")
        elif not poll[:1].isdigit() or (FIXED and not poll.isalnum()):
            self._send(200, "no go")
        else:
            safe = poll.replace("<", "&lt;").replace(">", "&gt;")
            self._send(200, "<script>function YOPPollBasicIsFacebookBrowser() {}\n"
                            f"window.opener.YOPPollBasicUpdateToken( {safe}, '0123456789');</script>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
