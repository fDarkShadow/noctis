#!/usr/bin/env python3
"""WordPress mock for the iPanorama 360, Mooberry Book Manager, Post Grid Master, Robo Gallery and SEOPress tests.

MOCK_PRODUCT: ipano | moob | pgm | robo | seopress.
LOT5376_MODE: vuln | patched.
MOCK_MODE: (empty) | subdir (WordPress under /wordpress) | other (catch-all site that is not the plugin)
           | noprobe (only the readme answers as the plugin) | stale (patched code behind a vulnerable readme)
           | noreadme (readme blocked, nonce check switched off) | throttled (first tour request answers 429)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5376_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "robo")
MODE = os.environ.get("MOCK_MODE", "")
PREFIX = "/wordpress" if MODE == "subdir" else ""

# plugin directory, readme file, readme title, vulnerable version, fixed version
PLUGINS = {
    "ipano": ("ipanorama-360-virtual-tour-builder-lite", "readme.txt", "iPanorama 360 -  WordPress Virtual Tour Builder", "1.8.1", "1.8.3"),
    "moob": ("mooberry-book-manager", "README.txt", "Mooberry Book Manager", "4.15.12", "4.15.13"),
    "pgm": ("ajax-filter-posts", "readme.txt", "Post Grid Master - Custom Post Types, Taxonomies & Ajax Filter", "3.4.7", "3.4.8"),
    "robo": ("robo-gallery", "readme.txt", "Photo Gallery, Images, Slider in Rbs Image Gallery", "3.2.18", "3.2.19"),
    "seopress": ("wp-seopress", "readme.txt", "SEOPress - On-site SEO", "7.7.1", "7.7.2"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code, obj):
        # PHP escapes slashes in JSON
        self._send(code, json.dumps(obj).replace("/", "\\/"), "application/json; charset=UTF-8")

    def _route(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, "<html><body>Welcome. Error: nothing to see.</body></html>")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        slug, readme, title, old, new = PLUGINS[PRODUCT]
        if path == f"/wp-content/plugins/{slug}/{readme}" and MODE != "noreadme":
            ver = old if VULN or MODE == "stale" else new
            return self._send(200, f"=== {title} ===\nStable tag: {ver}\n\n== Changelog ==\n\n= {ver} =\n* Fix\n", "text/plain")
        if MODE == "noprobe":
            return self._send(404, "Not found")
        if MODE == "noreadme" and PRODUCT == "pgm" and self.command == "POST":
            return self._send(200, '<div class="gm-no-posts-found">No posts found</div>')
        return getattr(self, "_" + PRODUCT)(path, url.query, parse_qs(url.query))

    def _robo(self, path, query, q):
        if path == "/" and q.get("rest_route") == ["/robogallery/v1/images/999999999"]:
            if VULN:
                return self._json(200, ["Error::incorrect input id"])
            return self._json(401, {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.", "data": {"status": 401}})
        return self._send(404, "Not found")

    def _pgm(self, path, query, q):
        if self.command == "POST" and path == "/wp-admin/admin-ajax.php":
            form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
            if form.get("action") == ["asr_filter_posts"]:
                if VULN:
                    return self._send(200, '<div class="gm-no-posts-found">No posts found</div>')
                return self._send(200, "Permission Denied. Please disable nonce check from settings.")
            return self._send(400, "0")
        return self._send(404, "Not found")

    def _ipano(self, path, query, q):
        # tour 1 is active, tour 2 is deactivated
        prefix = "ipanorama/virtualtour/"
        first = query.split("&")[0]
        if path == "/" and first.startswith(prefix):
            tour = first[len(prefix):]
            if MODE == "throttled" and "mode" not in q:
                return self._send(429, "Too Many Requests")
            if tour == "1" or (tour == "2" and VULN and q.get("mode") == ["preview"]):
                return self._send(200, f'<link id="ipanorama-preview-css-css" /><div class="ipanorama ipnrm-{tour}" data-item-id="{tour}"></div>')
            return self._send(301, "")
        return self._send(404, "Not found")

    def _moob(self, path, query, q):
        export = "/wp-content/plugins/mooberry-book-manager/includes/admin/export."
        if VULN and path == export + "csv":
            return self._send(200, "title,summary\n", "text/csv")
        return self._send(404, "Not found")

    def _seopress(self, path, query, q):
        route = q.get("rest_route", [""])[0]
        if path == "/" and route == "/wp/v2/posts":
            return self._json(200, [{"id": 6, "content": {"protected": True}, "x": "😀 a/b"}, {"id": 1, "content": {"protected": False}}])
        if path == "/" and route == "/wp/v2/pages":
            return self._json(200, [])
        if path == "/" and route == "/seopress/v1/posts/6":
            if VULN:
                return self._json(200, {"success": True, "data": {"title": "Members only - Site", "description": "Text of the protected post"}})
            return self._json(200, {"success": True})
        return self._send(404, "Not found")

    def do_GET(self):
        self._route()

    def do_HEAD(self):
        self._route()

    def do_POST(self):
        self._route()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
