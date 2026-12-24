#!/usr/bin/env python3
"""WordPress plugins of the 2026 CVE lot 89.

WP89_PRODUCT: jssor | scf | dologin | eventer | blocksy
WP89_MODE:    vuln | patched
WP89_VARIANT: "" | other (same paths, another product) | assets (blocksy: no readme)
              | namesake (eventer: the wordpress.org plugin)
WP89_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import hashlib
import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("WP89_PRODUCT", "jssor")
VULN = os.environ.get("WP89_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WP89_VARIANT", "")
PREFIX = os.environ.get("WP89_PREFIX", "")

# product -> (slug, readme header, vulnerable version, fixed version)
PLUGINS = {
    "dologin": ("dologin", "DoLogin Security", "4.3", "4.4"),
    "eventer": ("eventer", "Eventer - WordPress Event & Booking Manager", "4.4.4", "4.4.5"),
    "blocksy": ("blocksy-companion-pro", "Blocksy Companion", "2.1.46", "2.1.47"),
}
SALT = "gcGbqzGrQI2PU2m6yfjAOIJDE8"
NONCE = secrets.token_hex(5)
VERSION_PHP = "<?php\n/**\n * WordPress Version\n */\n\n$wp_version = '6.8.3';\n"


def files():
    if PRODUCT not in PLUGINS:
        return {}
    slug, header, vuln, fixed = PLUGINS[PRODUCT]
    version = vuln if VULN else fixed
    base = "/wp-content/plugins/%s/" % slug
    if VARIANT == "other":
        if PRODUCT == "blocksy":
            free = "/wp-content/plugins/blocksy-companion/"
            return {free + "readme.txt": "=== Blocksy Companion ===\nStable tag: 2.1.28\n",
                    "/": '<link href="%sstatic/bundle/main.min.css?ver=2.1.28">' % free}
        return {base + "readme.txt": "=== Another Plugin ===\nStable tag: 1.0\n"}
    if VARIANT == "namesake" and PRODUCT == "eventer":
        return {base + "readme.txt": "=== Eventer ===\nStable tag: 0.1.1\nShortcodes\n* [eventer_submit_form]\n"}
    link = '<html><link rel="stylesheet" href="%s%sstatic/bundle/main.min.css?ver=%s" /></html>' % (PREFIX, base, version)
    if VARIANT == "assets":
        return {"/": link}
    return {base + "readme.txt": "=== %s ===\nStable tag: %s\n" % (header, version), "/": link}


FILES = files()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self):
        parts = urlsplit(self.path)
        if not parts.path.startswith(PREFIX + "/"):
            return None, {}
        return parts.path[len(PREFIX):], parse_qs(parts.query)

    def do_GET(self):
        path, query = self._route()
        if PRODUCT == "jssor" and path == "/" and query.get("method") == ["crop_img"]:
            wanted = query.get("url", [""])[0]
            if wanted != PREFIX + "/wp-includes/version.php":
                return self._send(400, "")
            if VARIANT == "other":
                return self._send(200, "<html><body>Home</body></html>", "text/html")
            if VULN:
                return self._send(200, VERSION_PHP, "text/x-php")
            return self._send(404, "")
        if path in FILES:
            return self._send(200, FILES[path])
        if path == "/":
            return self._send(200, "<html><body>Home</body></html>", "text/html")
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        path, _ = self._route()
        if PRODUCT != "scf" or path != "/wp-admin/admin-ajax.php" or VARIANT == "other":
            return self._send(400, "0")
        action = form.get("action")
        if action == "scf_get_id_upload":
            body = {"success": True, "data": {"ID": "1234567890", "hash": "$wp$2y$10$x", "nonce": NONCE}}
        elif action == "scf_remove_file_upload":
            signed = hashlib.md5((SALT + form.get("id", "")).encode()).hexdigest()
            if form.get("nonce") != NONCE:
                error = "nonce incorrect"
            elif not VULN or form.get("hash") != signed:
                # a fixed build signs with a per-site secret
                error = "hash error"
            else:
                error = "dir not found"
            body = {"success": False, "data": error}
        else:
            return self._send(400, "0")
        return self._send(200, json.dumps(body, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
