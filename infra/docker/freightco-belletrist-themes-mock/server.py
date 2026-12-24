#!/usr/bin/env python3
# WordPress sites carrying one of the themes of CVE-2025-69406/69407/69408/69409/69410.
# MOCK_PRODUCT selects the slug. MOCK_MODE: vuln or patched (first version outside the range).
# MOCK_VARIANT=other serves a different theme under the same path, vendor the same name by another author.
# MOCK_PREFIX: sub-directory install.
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "freightco")
MODE = os.environ.get("MOCK_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

TITLE, VENDOR, BAD, GOOD = {
    "freightco": ("FreightCo", "ThemeREX", "1.1.7", "1.1.8"),
    "struktur": ("Struktur", "Select-Themes", "2.5.1", "2.5.2"),
    "healthfirst": ("HealthFirst", "Mikado-Themes", "1.0.1", "1.2.1"),
    "pj": ("PJ | Life & Business Coaching", "axiomthemes", "3.0.0", "3.0.1"),
    "belletrist": ("Belletrist", "Edge-Themes", "1.2", "1.2.1"),
}[PRODUCT]
VERSION = GOOD if MODE == "patched" else BAD
if VARIANT == "other":
    TITLE, VENDOR = "Some Other Theme", "Somebody"
elif VARIANT == "vendor":
    VENDOR = "Somebody"

STYLE = f"/*\nTheme Name: {TITLE}\nAuthor: {VENDOR}\nVersion: {VERSION}\nText Domain: {PRODUCT}\n*/\n"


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
        if urlsplit(self.path).path == f"{PREFIX}/wp-content/themes/{PRODUCT}/style.css":
            return self.reply(200, "text/css", STYLE)
        self.reply(404, "text/plain", "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
