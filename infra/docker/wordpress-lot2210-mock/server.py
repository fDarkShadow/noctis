#!/usr/bin/env python3
"""WordPress theme stylesheets and InWave Jobs markers. MOCK_MODE: <vuln|patched|other|proxy|noplugin>-<product>"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE, _, PRODUCT = os.environ.get("MOCK_MODE", "patched-cardealer").partition("-")

# slug, theme name, vendor, vulnerable version, fixed version
THEMES = {
    "cardealer": ("cardealer", "Car Dealer", "ThemeMakers", "1.6.7", "1.6.8"),
    "couponxl": ("couponxl", "CouponXL", "pebas", "4.5.0", "4.5.1"),
    "avantage": ("avantage", "Avantage", "BoldThemes", "2.4.9", "2.5.0"),
    "medicare": ("medicare", "Medicare", "BoldThemes", "2.1.0", "2.1.1"),
}


def stylesheet(name, author, version):
    return "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\n" % (name, author, version)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if PRODUCT == "iwjob":
            return self.iwjob(path)
        slug, name, author, old, new = THEMES[PRODUCT]
        if path != "/wp-content/themes/%s/style.css" % slug:
            return self._send(404, "Not found")
        if MODE == "other":
            # Same directory and theme name, another vendor (CouponXL: another theme).
            if PRODUCT == "couponxl":
                name = "CouponXL Lookalike Shop"
            author = "Potenza Global Solutions" if PRODUCT == "cardealer" else "Another Author"
        self._send(200, stylesheet(name, author, new if MODE == "patched" else old), "text/css")

    def iwjob(self, path):
        # vuln/patched: the plugin serves its readme. proxy: InJob theme only. noplugin: InJob without iwjob. subdir: vuln under /blog.
        version = "3.5.9" if MODE == "patched" else "3.5.8"
        prefix = ""
        if MODE == "subdir":
            # WordPress under /blog, "/" redirecting there.
            if path == "/":
                self.send_response(302)
                self.send_header("Location", "/blog/")
                self.send_header("Content-Length", "0")
                return self.end_headers()
            if not path.startswith("/blog/"):
                return self._send(404, "Not found")
            path, prefix = path[5:], "/blog"
        if path == "/wp-content/plugins/iwjob/readme.txt" and MODE in ("vuln", "patched", "subdir"):
            return self._send(200, "=== InWave Jobs ===\nStable tag: %s\n" % version, "text/plain")
        if path == "/":
            plugin = "" if MODE in ("noplugin", "other") else \
                '<link rel="stylesheet" href="%s/wp-content/plugins/iwjob/assets/css/style.css">' % prefix
            return self._send(200, "<html><head>%s</head><body>Jobs</body></html>" % plugin)
        if path == "/wp-content/themes/injob/style.css" and MODE != "other":
            return self._send(200, stylesheet("InJob", "InwaveThemes", version), "text/css")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
