#!/usr/bin/env python3
"""Mock for DATAGerry (CVE-2024-50967) and the WordPress plugins WP Menu Image, WP Travel and Master Addons.

LOT5166_MODE: vuln | patched | guarded (affected version, probe refused) | noprobe (affected version, probed route
missing) | catchall (every request gets the same reply). LOT5166_DIR: WordPress subdirectory. LOT5166_VERSION: readme
version override.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT5166_MODE", "patched")
DIR = os.environ.get("LOT5166_DIR", "")
NEW = MODE == "patched"

PLUGINS = {
    "wp-menu-image": ("=== WP Menu Image ===", "2.2", "2.3"),
    "wp-travel": (" === WP Travel - Ultimate Travel Booking System ===", "9.6.0", "9.7.0"),
    "master-addons": ("=== Master Addons - Free Widgets for Elementor ===", "2.0.6.1", "2.0.6.2"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _missing(self):
        # noprobe: the REST API itself is unreachable; otherwise WordPress says the route does not exist
        if MODE == "noprobe":
            return self._send(404, "Not found", "text/html")
        self._send(404, '{"code":"rest_no_route"}')

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, "", "text/html")
        if path == "/rest/":
            version = "3.3.0" if NEW else "2.2.0"
            return self._send(200, '{\n  "title": "DATAGERRY",\n  "version": "%s",\n  "connected": true\n}' % version)
        if path == "/rest/rights/":
            if MODE == "vuln":
                return self._send(200, '{\n  "results": [\n    {\n      "level": 0,\n      "name": "base.*"\n    }\n  ],\n'
                                       '  "total": 67,\n  "model": "Right"\n}')
            if MODE == "noprobe":
                return self._missing()
            return self._send(401, '{"description":"The server could not verify that you are authorized"}')
        for slug, (title, old, new) in PLUGINS.items():
            if path == "%s/wp-content/plugins/%s/readme.txt" % (DIR, slug):
                return self._send(200, "%s\nStable tag: %s\n" % (title, os.environ.get("LOT5166_VERSION") or (new if NEW else old)), "text/plain")
        if path == DIR + "/wp-json/masteraddons/v2/select2/singular_list/":
            if MODE == "vuln":
                return self._send(200, '{"results":[{"id":2,"text":"Sample Page"}]}')
            if MODE != "noprobe":
                return self._send(200, "")
        self._missing()

    def do_OPTIONS(self):
        route = DIR + "/wp-json/wp-travel/v1/export-settings-data"
        if MODE == "catchall":
            return self._send(200, "", "text/html", {"Allow": "GET"})
        if MODE == "noprobe" or urlsplit(self.path).path != route:
            return self._missing()
        body = '{"namespace":"wp-travel/v1","methods":["GET"],"endpoints":[{"methods":["GET"],"args":[]}]}'
        self._send(200, body, headers={"Allow": "GET"} if MODE == "vuln" else None)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if MODE == "catchall":
            return self._send(200, "", "text/html")
        if urlsplit(self.path).path != DIR + "/wp-admin/admin-ajax.php" or MODE == "noprobe":
            return self._missing()
        if MODE == "vuln" and form.get("action") == ["del_img"] and form.get("menu_id") == ["0"]:
            return self._send(200, "", "text/html")
        self._send(400, "0", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
