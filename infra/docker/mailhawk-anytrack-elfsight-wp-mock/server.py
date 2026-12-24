#!/usr/bin/env python3
# WordPress sites for CVE-2025-31015 (mailhawk), 31030 (lingotek), 31041 (anytrack) and 31045 (elfsight).
# MOCK_PRODUCT selects the plugin. MOCK_MODE: vuln or patched.
# MOCK_VARIANT: other (another plugin's readme), assets (elfsight without readme), libs (only a bundled library),
#               catchall (anytrack: every request redirects to the plugin's list),
#               trunk (mailhawk readme with "Stable tag: trunk", dated by its changelog). MOCK_PREFIX: sub-directory install.
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "mailhawk")
MODE = os.environ.get("MOCK_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

SLUG, TITLE, BAD, GOOD = {
    "mailhawk": ("mailhawk", "WordPress SMTP Service, Email Delivery Solved! \u2014 MailHawk", "1.3.1", "1.3.2"),
    "lingotek": ("lingotek-translation", "Ray Enterprise Translation", "1.7.0", "1.7.1"),
    "anytrack": ("anytrack-affiliate-link-manager", "AnyTrack Affiliate Link Manager", "1.0.4", "1.5.5"),
    "elfsight": ("elfsight-contact-form", "Elfsight Contact Form", "2.3.1", "2.4.0"),
}[PRODUCT]
VERSION = GOOD if MODE == "patched" else BAD
if VARIANT == "other":
    TITLE = "Some Other Plugin"
README = f"=== {TITLE} ===\nContributors: elfsight\nStable tag: {VERSION}\n"
if VARIANT == "trunk":
    README = f"=== MailHawk ===\nStable tag: trunk\n\n== Changelog ==\n\n= {VERSION if MODE == 'vuln' else '1.3.2'} (2020-05-27) =\n* Fix.\n"
LIST = "/wp-admin/edit.php?post_type=custom_redirect"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, content_type, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        plugin = f"{PREFIX}/wp-content/plugins/{SLUG}"
        if url.path == f"{plugin}/readme.txt" and VARIANT not in ("assets", "libs"):
            return self.reply(200, "text/plain; charset=utf-8", README)
        if url.path == f"{PREFIX}/":
            if PRODUCT == "anytrack":
                delete = "custom_delete" in parse_qs(url.query, keep_blank_values=True)
                if VARIANT == "catchall" or (delete and MODE == "vuln"):
                    return self.reply(302, "text/html", "", [("Location", PREFIX + LIST)])
                if delete:
                    return self.reply(500, "text/html", "Access denied. You must be logged in and have administrator access.")
            name = "assets/swiper.min.js" if VARIANT == "libs" else "assets/js/elfsight-contact-form.js"
            return self.reply(200, "text/html", f"<html><script src='{plugin}/{name}?ver={VERSION}'></script></html>")
        self.reply(404, "text/plain", "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
