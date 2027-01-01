#!/usr/bin/env python3
"""WordPress-like mock for the lot 2217 CVE-2025 tests (three themes, two plugins)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")

THEMES = {
    "organic-beauty": ("Organic Beauty", "ThemeREX", "1.4.6", "1.4.7"),
    "amwerk": ("Amwerk", "BoldThemes", "1.2.0", "1.3.0"),
    "couponxxl": ("CouponXxL", "pebas", "3.0.0", "3.1.0"),
}
SLD = "/wp-content/plugins/qc-simple-link-directory/"
WFM = "/wp-content/plugins/wp-funnel-manager/readme.txt"
VULNERABLE = MODE in ("vuln", "version_only", "assets")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _asset(self, path, ver):
        return "<link rel='stylesheet' href='%sassets/%s?ver=%s' />" % (SLD, path, ver)

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        for slug, (name, author, old, new) in THEMES.items():
            if path == "/wp-content/themes/%s/style.css" % slug:
                if MODE == "other":
                    name, author, old = "Storefront", "Automattic", "1.0.0"
                version = old if VULNERABLE else new
                if MODE == "other":
                    version = old
                return self._send(200, "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\n" % (name, author, version), "text/css")
        if path == SLD + "readme.txt" and MODE not in ("assets", "libs"):
            name = "Other Links" if MODE == "other" else "Simple Link Directory Pro"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, "14.8.0" if VULNERABLE or MODE == "other" else "14.8.1"))
        if path == WFM:
            name = "Other Funnels" if MODE == "other" else "WP Funnel Manager"
            ver = "1.4.0" if VULNERABLE or MODE == "other" else "1.4.1"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, ver))
        if path == "/" and query.get("rest_route") == ["/wp/v2/wpfunnel_head"]:
            if MODE in ("vuln", "patched", "broken"):
                return self._send(200, '[{"slug":"sales-course","type":"wpfunnel_head"}]', "application/json")
            if MODE == "version_only":
                return self._send(200, "[]", "application/json")
        if path == "/" and query.get("wpfunnel_head") == ["sales-course"] and MODE in ("vuln", "patched", "broken"):
            cookie = unquote(self.headers.get("Cookie", ""))
            if MODE == "broken" or (MODE == "vuln" and 'O:8:"DateTime":0:{}' in cookie):
                return self._send(500, "<p>There has been a critical error on this website.</p>", "text/html")
            return self._send(200, "<h1>Sales course</h1>", "text/html")
        if path == "/":
            tags = ""
            if MODE == "assets":
                tags = self._asset("css/directory-style.css", "14.8.0")
            elif MODE == "corever":
                tags = '<meta name="generator" content="WordPress 8.1" />' + self._asset("css/directory-style.css", "8.1")
            elif MODE == "libs":
                tags = self._asset("js/swiper.min.js", "8.4.5") + self._asset("lib/select2/select2.min.css", "13.0.1")
            return self._send(200, "<html><head>%s</head><body>Home</body></html>" % tags, "text/html")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
