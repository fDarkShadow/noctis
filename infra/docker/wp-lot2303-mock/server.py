#!/usr/bin/env python3
"""WordPress LFI version tests, lot 2303. MOCK_MODE: <vuln|patched|other|assets|assetsfixed|libs|stale>-<slug>"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE, _, SLUG = os.environ.get("MOCK_MODE", "patched-nuss").partition("-")

# slug: (display name, vulnerable version, later version)
PLUGINS = {
    "zikzag-core": ("Zikzag Core", "1.4.5", "1.4.6"),
    "edge-cpt": ("Edge CPT", "1.4", "1.5"),
    "uxper-booking": ("Uxper Booking", "1.3.3", "1.3.4"),
}
# slug: (theme name, author, vulnerable version, later version)
THEMES = {
    "nuss": ("Nuss", "Uxper", "1.3.3", "1.3.4"),
    "glamchic": ("GlamChic", "AncoraThemes", "1.0.11", "1.0.12"),
}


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

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if SLUG in THEMES:
            name, author, old, new = THEMES[SLUG]
            if path != "/wp-content/themes/%s/style.css" % SLUG:
                return self._send(404, "Not found")
            if MODE == "other":  # same directory, another theme
                name, author = name + "ia Shop", "Another Author"
            version = new if MODE == "patched" else old
            return self._send(200, "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\n" % (name, author, version), "text/css")

        name, old, new = PLUGINS[SLUG]
        version = new if MODE in ("patched", "assetsfixed", "stale") else old
        base = "/wp-content/plugins/%s/" % SLUG
        if path == base + "readme.txt" and MODE not in ("assets", "assetsfixed", "libs"):
            if MODE == "other":  # same directory, another product
                return self._send(200, "=== Other Gallery ===\nStable tag: 1.0\n")
            # "stale": the release updated its assets but not the readme tag.
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, "1.0.1" if MODE == "stale" else version))
        if path == "/":
            html = '<meta name="generator" content="WordPress 6.8.2" />\n'
            html += '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>\n'
            if MODE != "other":
                # Bundled libraries carry their own, older-looking versions.
                for lib in ("assets/libs/swiper/swiper.min.js?ver=1.2.0", "assets/js/magnific-popup.min.js?ver=1.1.0"):
                    html += '<script src="%s%s"></script>\n' % (base, lib)
            if MODE not in ("other", "libs"):
                html += '<link href="%sassets/css/%s.min.css?ver=%s" rel="stylesheet" />\n' % (base, SLUG, version)
            return self._send(200, html, "text/html")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
