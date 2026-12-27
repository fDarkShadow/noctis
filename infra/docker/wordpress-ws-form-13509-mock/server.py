#!/usr/bin/env python3
"""Mock of a WordPress site for CVE-2024-13509: vuln, patched or other (no plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
DIR = os.environ.get("MOCK_DIR", "")
VERSION = "1.10.14" if MODE == "patched" else "1.10.13"
PRO = os.environ.get("MOCK_KIND", "lite")
LIBS = '<script src="/wp-content/plugins/ws-form/public/js/external/coloris.min.js?ver=0.1.0"></script>'
TAG = '<script src="%s/wp-content/plugins/ws-form-pro/public/js/ws-form-public.min.js?ver=%s"></script>'
if PRO == "old":
    # releases 1.5.4 to 1.8.11 have another readme title
    ROUTES = {DIR + "/wp-content/plugins/ws-form/readme.txt": ("=== Contact Form by WS Form - Drag & Drop Contact Form Builder for WordPress ===\nStable tag: 1.8.11\n",)}
elif PRO == "lite":
    ROUTES = {DIR + "/wp-content/plugins/ws-form/readme.txt": ("=== WS Form LITE ===\nStable tag: " + VERSION + "\n",)}
else:
    body = LIBS if PRO == "libs" else LIBS + TAG % (DIR, VERSION)
    ROUTES = {DIR + "/": ("<html><head>" + body + "</head></html>", "text/html")}
    if PRO == "stale":
        ROUTES[DIR + "/"] = ("<html><head>" + TAG % (DIR, "1.10.14") + "</head></html>", "text/html")
        ROUTES[DIR + "/wp-content/plugins/ws-form/readme.txt"] = ("=== WS Form LITE ===\nStable tag: 1.9.0\n",)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE != "other" and path in ROUTES:
            self._send(200, *ROUTES[path])
        elif path == DIR + "/":
            self._send(200, "<html><body>Welcome</body></html>", "text/html")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
