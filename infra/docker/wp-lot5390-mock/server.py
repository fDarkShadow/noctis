#!/usr/bin/env python3
"""WordPress mock for the FileBird Document Library, Chained Quiz, WP2Speed Faster and WP Accessibility Helper tests.

MOCK_PRODUCT: filebird | chained | wp2speed | wah.
LOT5390_MODE: vuln | patched.
MOCK_MODE: (empty) | subdir (WordPress under /blog) | other (catch-all site that is not the plugin)
           | noprobe (only the readme answers as the plugin) | nofiles (vulnerable, no file sorted in a folder)
           | noreadme (readme blocked)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5390_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "filebird")
MODE = os.environ.get("MOCK_MODE", "")
PREFIX = "/blog" if MODE == "subdir" else ""

# plugin directory, readme title, stable tag of the vulnerable and of the fixed release
PLUGINS = {
    "filebird": ("filebird-document-library", "FileBird Document Library", "2.0.6", "2.0.8.1"),
    # releases up to 1.3.2.8 kept "Stable tag: 1.3.2"
    "chained": ("chained-quiz", "Chained Quiz", "1.3.2", "1.3.2.9"),
    "wp2speed": ("wp2speed", "WP2Speed Faster - Optimize PageSpeed Insights Score 90-100", "1.0.1", "1.0.2"),
    # 0.6.2.9 announces 0.6.2.8
    "wah": ("wp-accessibility-helper", "WP Accessibility Helper (WAH)", "0.6.2.8", "0.6.3"),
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
        self._send(code, json.dumps(obj, separators=(",", ":")).replace("/", "\\/"), "application/json; charset=UTF-8")

    def _no_route(self):
        self._json(404, {"code": "rest_no_route", "message": "No route was found.", "data": {"status": 404}})

    def _route(self, payload=b""):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, "<html><body>Welcome. \"theme\":\"x\" \"files\":[{}]</body></html>")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        slug, title, old, new = PLUGINS[PRODUCT]
        if path == f"/wp-content/plugins/{slug}/readme.txt" and MODE != "noreadme":
            ver = old if VULN else new
            tag = f" - Stable Tag: {ver}" if PRODUCT == "wp2speed" else f"Stable tag: {ver}"
            return self._send(200, f"=== {title} ===\n{tag}\n\n== Changelog ==\n\n= {ver} =\n* Fix\n", "text/plain")
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if path != "/" or MODE == "noprobe":
            return self._send(404, "Not found")
        if PRODUCT == "filebird" and route == "/filebird/v1/get-attachments" and self.command == "POST":
            return self._files(payload)
        if PRODUCT == "wp2speed" and route == "/hw/list_components" and VULN:
            return self._json(200, {"theme": "twentytwentyfour", "plugin": "akismet,wp2speed", "domain": "localhost"})
        if PRODUCT == "wp2speed" and route == "/hw/find_attachment":
            if VULN and parse_qs(url.query).get("token") == ["hw837939@code140390"]:
                return self._json(200, {"urls": [], "count": 0})
            return self._json(401, {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.",
                                    "data": {"status": 401}})
        if route:
            return self._no_route()
        return self._send(200, "<html><body>WordPress</body></html>")

    def _files(self, payload):
        empty = {"files": [], "foundPosts": 0, "maxNumPages": 0}
        try:
            folders = json.loads(payload)["selectedFolder"]
        except (ValueError, KeyError, TypeError):
            return self._json(200, empty)
        # the fixed release decrypts folder identifiers from visitors: plain numbers select nothing
        if not VULN or MODE == "nofiles" or 3 not in folders:
            return self._json(200, empty)
        url = "http://localhost/wp-content/uploads/report.pdf"
        self._json(200, {"files": [{"title": "report", "type": "pdf", "url": url, "link": url}], "foundPosts": 4, "maxNumPages": 4})

    def do_GET(self):
        self._route()

    def do_HEAD(self):
        self._route()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(self.rfile.read(min(length, 65536)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
