#!/usr/bin/env python3
"""Argo CD settings API and WordPress plugin files for the lot 5386 tests."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

from mocklib import serve

VULN = os.environ.get("LOT5386_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
MODE = os.environ.get("MOCK_MODE", "")

# product -> (slug, readme file, readme title, last affected version, first fixed version)
PLUGINS = {
    "affiliate": ("affiliate-toolkit-starter", "readme.txt", "affiliate-toolkit", "3.4.4", "3.4.5"),
    "optinly": ("optinly", "readme.txt", "Optinly - Exit Intent Popups", "1.0.18", "1.0.19"),
    "kanban": ("kanban", "readme.txt", "Kanban Boards for WordPress", "2.5.21", "2.5.22"),
    "cf7db": ("advanced-cf7-db", "README.txt", "Advanced Contact form 7 DB", "2.0.2", "2.0.3"),
}
LOG = "2026-12-27 22:20:23 - DEBUG --> import started \n2026-12-27 22:20:23 - ERROR --> shop request failed \n"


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

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

    def _readme(self):
        _, _, title, last, fixed = PLUGINS[PRODUCT]
        ver = last if VULN else fixed
        if MODE == "other":
            title = "Another Plugin"
        if MODE == "old":
            return "=== Kanban for WordPress ===\nVersion: 2.3.1\n"
        if MODE == "lagging":
            return f"=== {title} ===\nStable tag: {last}\n\n== Changelog ==\n\n= {fixed} =\n"
        if PRODUCT == "affiliate":
            # the real readme keeps an old Stable tag
            return f"=== {title} ===\nStable tag: 3.2\n\n== Changelog ==\n\n= {ver} =\n* fixes\n\n= 3.4.3 =\n"
        if PRODUCT == "kanban":
            return f"=== {title} ===\nVersion:            {ver}\n\n== Changelog ==\n\n== Upgrade Notice ==\n\n= 1.1 =\n"
        return f"=== {title} ===\nStable tag: {ver}\n\n== Changelog ==\n\n= {ver} =\n"

    def _route(self, method):
        url = urlparse(self.path)
        path = url.path
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % unquote(self.path), "text/html")
        if MODE == "rootinactive" and path == "/" and url.query.startswith("rest_route="):
            # a WordPress without the plugin at the web root, the affected one under /blog
            return self._json(404, {"code": "rest_no_route", "message": "No route was found"})
        if MODE in ("subdir", "rootinactive"):
            prefix = "/argocd" if PRODUCT == "argocd" else "/blog"
            if not path.startswith(prefix + "/"):
                return self._send(404, "Not found")
            path = path[len(prefix):]
        if PRODUCT == "argocd":
            if method != "GET" or path != "/api/v1/settings":
                return self._send(404, "Not found")
            if MODE == "other":
                return self._json(200, {"name": "another application", "passwordPattern": "^.{8,32}$"})
            doc = {"url": "https://argocd.example.com", "appLabelKey": "app.kubernetes.io/instance",
                   "userLoginsDisabled": False, "kustomizeOptions": {}}
            if VULN:
                doc["passwordPattern"] = "^.{8,32}$"
            return self._json(200, doc)
        if PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        slug, readme, _, _, _ = PLUGINS[PRODUCT]
        base = f"/wp-content/plugins/{slug}/"
        if method == "GET" and path == base + readme:
            return self._send(200, self._readme())
        if PRODUCT == "affiliate" and method == "GET" and path == base + "log/log.txt":
            # "version": logging never enabled; "fixedlog": the fixed release, which no longer writes there
            if VULN and MODE not in ("version", "other"):
                return self._send(200, LOG)
            return self._send(404, "Not found")
        if PRODUCT == "optinly" and method == "POST" and url.query == "rest_route=/optinly/v1/settings":
            if MODE == "inactive" or MODE == "other":
                return self._json(404, {"code": "rest_no_route", "message": "No route was found"})
            if MODE == "version":
                return self._send(403, "REST API disabled")
            if VULN:
                return self._json(200, {"success": False, "data": "Nonce not found"})
            return self._json(401, {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that."})
        self._send(404, "Not found")

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._route("POST")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
