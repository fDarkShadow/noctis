#!/usr/bin/env python3
# WordPress sites carrying one of the themes or the plugin of CVE-2025-49370/49371/49383/49416/49426.
# MOCK_PRODUCT selects the slug. MOCK_MODE: vuln or patched (first version outside the range).
# MOCK_VARIANT=other serves a different product under the same path, vendor the same name by another author;
# noajax: FW Gallery with admin-ajax.php closed; catchall: every admin-ajax.php request answers an OPML file.
# MOCK_PREFIX: sub-directory install.
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "lymcoin")
MODE = os.environ.get("MOCK_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

SLUG, TITLE, VENDOR, BAD, GOOD = {
    "lymcoin": ("lymcoin", "Lymcoin", "AncoraThemes", "1.3.12", "1.3.13"),
    "strux": ("strux", "Strux", "AncoraThemes", "1.9", "1.9.1"),
    "neresa": ("neresa-wp", "Neresa", "CocoBasic", "1.3", "1.4"),
    "kitring": ("kitring", "Kitring", "Dahz", "2.8", "2.8.1"),
    "fw-gallery": ("fw-gallery", "FW Gallery - Photo gallery", "Fastw3b", "6.6.3", "9.0.3"),
}[PRODUCT]
PLUGIN = PRODUCT == "fw-gallery"
VERSION = GOOD if MODE == "patched" else BAD
if VARIANT == "other":
    TITLE, VENDOR = "Some Other Product", "Somebody"
elif VARIANT == "vendor":
    VENDOR = "Somebody"

OPML = """<?xml version="1.0"?>
<opml version="1.0">
\t<head>
\t\t<title>Links for lab</title>
\t\t<dateCreated>Thu, 24 Dec 2026 15:00:00 GMT</dateCreated>
\t</head>
\t<body>
</body>
</opml>
"""


def page():
    if not PLUGIN:
        return f"/*\nTheme Name: {TITLE}\nAuthor: {VENDOR}\nVersion: {VERSION}\nText Domain: {SLUG}\n*/\n"
    return f"=== {TITLE} ===\nContributors: {VENDOR}\nStable tag: {VERSION}\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, content_type, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        folder, name = ("plugins", "readme.txt") if PLUGIN else ("themes", "style.css")
        if url.path == f"{PREFIX}/wp-content/{folder}/{SLUG}/{name}":
            return self.reply(200, "text/plain" if PLUGIN else "text/css", page())
        if PLUGIN and url.path == f"{PREFIX}/wp-admin/admin-ajax.php":
            if VARIANT == "catchall":
                return self.reply(200, "text/xml", OPML)
            query = parse_qs(url.query)
            routed = query.get("action") == ["fwmgajax"] and query.get("format") == ["raw"] and query.get("view") == ["translation"]
            if MODE == "vuln" and VARIANT != "noajax" and routed:
                # a missing template falls back to the view's default page
                if query.get("layout") == ["../../../../../../../wp-links-opml"]:
                    return self.reply(200, "text/xml", OPML)
                return self.reply(200, "text/html", 'class "fwmgHtmlformbehavior" not found')
            return self.reply(400, "text/html", "0")
        self.reply(404, "text/plain", "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
