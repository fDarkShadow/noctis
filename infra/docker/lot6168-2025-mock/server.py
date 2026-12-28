#!/usr/bin/env python3
# Mock of the WordPress plugins and theme of CVE-2025-31615 (Simple Contact Forms), -31625 (Useinfluence),
# -31626 (Support Helpdesk Ticket System Lite), -31636 (WP Post Modules for Elementor) and -31638 (Spare theme).
# MOCK_PRODUCT picks one. Readme titles, contributors and Stable tags of the three wordpress.org plugins are those of
# the official packages; where no fixed release exists the patched files are invented next releases. WP Post Modules
# and Spare are commercial: their files are invented.
# MOCK_MODE: vuln, vuln_assets (Post Modules: no readme, versioned assets on the home page), libs (Post Modules:
# only bundled libraries are versioned), patched, namesake (another product under the same path), other (not
# installed) or reflector (every request is echoed raw).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "contact")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
PLUGINS = "/wp-content/plugins/"


def readme(title, contributors, tag, extra=""):
    return f"=== {title} ===\nContributors: {contributors}\nStable tag: {tag}\n{extra}\n== Description ==\n\nText.\n"


def helpdesk(features, version):
    return readme("Support Helpdesk Ticket System Lite", "zinger252", "trunk",
                  f"\n= {features} =\nCan Create Helpdesk\n" + (f"\n== Changelog ==\n\n= {version} =\n* Changes\n" if version else ""))


def style(version):
    return f"/*\nTheme Name: Spare\nTheme URI: http://themeton.example/spare\nAuthor: themeton\nVersion: {version}\n*/\n"


# key: (public file, vulnerable content, fixed content)
PRODUCTS = {
    "contact": (PLUGINS + "simple-contact-forms/README.txt",
                readme("Simple Contact Forms", "owenr88", "1.6.4"), readme("Simple Contact Forms", "owenr88", "1.6.5")),
    "influence": (PLUGINS + "useinfluence/README.txt",
                  readme("Useinfluence", "useinfluence", "1.0.8"), readme("Useinfluence", "useinfluence", "1.0.9")),
    "helpdesk": (PLUGINS + "ticket-help-desk-system-lite/readme.txt",
                 helpdesk("Company Admin Features", None), helpdesk("Company Admin", "5.0.0")),
    "modules": (PLUGINS + "wp-post-modules-el/readme.txt",
                readme("WP Post Modules for Elementor", "saurabhsharma", "2.5.0"),
                readme("WP Post Modules for Elementor", "saurabhsharma", "2.6.0")),
    "spare": ("/wp-content/themes/spare/style.css", style("1.7"), style("1.8")),
}
PATH, VULN, FIXED = PRODUCTS[PRODUCT]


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

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "reflector":
            return self._send(200, f"<html><body>{unquote(self.path)}</body></html>")
        if not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        if path == "/":
            assets = '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
            base = PREFIX + PLUGINS + "wp-post-modules-el/assets/"
            if PRODUCT == "modules" and MODE == "vuln_assets":
                assets += (f'<link rel="stylesheet" href="{base}css/frontend.css?ver=2.5.0">'
                           f'<script src="{base}js/frontend.js?ver=2.5.0"></script>')
            if PRODUCT == "modules" and MODE == "libs":
                assets += (f'<script src="{base}js/swiper.min.js?ver=1.2.0"></script>'
                           f'<script src="{base}vendor/x.js?ver=2.0.1"></script>'
                           f'<script src="{base}js/flexslider.min.js?ver=2.2.0"></script>'
                           f'<script src="{base}js/counter.min.js?ver=1.5.0"></script>')
            return self._send(200, f"<html><head>{assets}</head><body>Home</body></html>")
        if path != PATH or MODE in ("other", "vuln_assets", "libs"):
            return self._send(404, "Not found")
        if MODE == "namesake":
            if PRODUCT == "spare":
                return self._send(200, "/*\nTheme Name: Spare\nAuthor: Someone Else\nVersion: 1.0\n*/\n", "text/css")
            return self._send(200, readme("Some Other Product", "nobody", "0.1"), "text/plain")
        return self._send(200, FIXED if MODE == "patched" else VULN, "text/plain; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
