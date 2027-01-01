#!/usr/bin/env python3
"""WordPress with DocCheck Login: 1.1.5 (vuln) sends the restricted page with the redirect, 1.1.6 exits."""
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("MOCK_VERSION_MODE", "patched") == "vuln"
MODE = os.environ.get("MOCK_MODE", "")
PREFIX = os.environ.get("WP_PREFIX", "")
VERSION = "1.1.5" if VULN else "1.1.6"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", extra=None):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, method, form):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        if MODE == "catchall":
            return self._send(302, "<html><body>ok</body></html>", "text/html", {"Location": "/?redirect=http://x/"})
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found", "text/plain")
        path = url.path[len(PREFIX):]
        if path == "/wp-content/plugins/doccheck-login/README.txt":
            name = "Another plugin" if MODE == "other_product" else "DocCheck Login"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, VERSION), "text/plain")
        if path == "/" and query.get("sitemap") == ["posts"]:
            loc = "http://%s%s/?page_id=36" % (self.headers.get("Host", "localhost"), PREFIX)
            return self._send(200, "<urlset><url><loc>%s</loc></url></urlset>" % loc, "application/xml")
        if route in ("/wp/v2/pages", "/wp/v2/posts"):
            if MODE == "no_rest":
                return self._send(401, {"code": "rest_cannot_access"})
            ids = (2, 36) if route.endswith("pages") else (1,)
            base = "http://%s%s/?page_id=" % (self.headers.get("Host", "localhost"), PREFIX)
            links = [{"link": base + str(i)} for i in ids]
            return self._send(200, json.dumps(links).replace("/", "\\/"))
        if path == "/" and query.get("page_id") == ["36"] and MODE != "no_proof":
            location = "%s/?page_id=10&redirect=http://%s%s/?page_id=36" % (PREFIX, self.headers.get("Host", "localhost"), PREFIX)
            body = "<html><body>Members only text</body></html>" if VULN else ""
            return self._send(302, body, "text/html", {"Location": location})
        if path == "/" and "page_id" in query:
            return self._send(200, "<html><body>Public page</body></html>", "text/html")
        return self._send(404, {"code": "rest_no_route"} if route else "Not found")

    def do_GET(self):
        self._handle("GET", {})

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        self._handle("POST", parse_qs(self.rfile.read(size).decode(errors="replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
