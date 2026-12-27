#!/usr/bin/env python3
"""Essential WP Real Estate listing deletion mock (CVE-2024-13318). Deletes nothing.

ESSENTIAL_MODE   vuln     1.1.3: the deletion action runs for anonymous visitors
                 patched  a hypothetical 1.1.4 that refuses it (403, "-1")
                 refused  1.1.3 readme, the action is refused (403, "-1")
                 inactive 1.1.3 readme, no handler runs ("0", status 400)
                 fatal    1.1.3 readme, admin-ajax.php fails with a PHP error
                 blocked  1.1.3 readme, every POST is forbidden
                 untraced 1.1.3 readme, the home page does not load the plugin
                 catchall another plugin's readme, every POST answers an empty 200
                 other    another plugin's readme
ESSENTIAL_PREFIX optional directory WordPress lives under, e.g. /blog
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ESSENTIAL_MODE", "patched")
PREFIX = os.environ.get("ESSENTIAL_PREFIX", "")
README = PREFIX + "/wp-content/plugins/essential-wp-real-estate/readme.txt"
AJAX = PREFIX + "/wp-admin/admin-ajax.php"


def readme(version):
    return "=== Essential WP Real Estate ===\nStable tag: " + version + "\n\n== Changelog ==\n= " + version + " =\n* fix\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _readme(self, path):
        if path != README:
            return False
        if MODE == "other":
            self._send(200, "=== Another Plugin ===\nStable tag: 0.1\n", "text/plain")
        else:
            self._send(200, readme("1.1.4" if MODE == "patched" else "1.1.3"), "text/plain")
        return True

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall" and url.path == README:
            return self._send(200, "=== Another Plugin ===\nStable tag: 0.1\n", "text/plain")
        if url.path == PREFIX + "/" and MODE not in ("untraced", "other", "catchall"):
            return self._send(200, '<link rel="stylesheet" href="/wp-content/plugins/essential-wp-real-estate/assets/css/main.css">')
        if not self._readme(url.path):
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if MODE == "catchall":
            return self._send(200, "")
        if urlsplit(self.path).path != AJAX or MODE == "other":
            return self._send(404, "Not found")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        if MODE == "fatal":
            return self._send(500, "There has been a critical error on this website.")
        if form.get("action") != ["cl_delete_listing_func"] or MODE == "inactive":
            return self._send(400, "0")
        if MODE in ("patched", "refused"):
            return self._send(403, "-1")
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
