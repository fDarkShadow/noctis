#!/usr/bin/env python3
"""WordPress plugins of CVE-2025-23619 to -23623.

PRODUCT: catch, captchelfie, causes, cbx or cf7. MODE: vuln (last affected release) or patched (2.2 for Catch
Duplicate Switcher; a hypothetical later release for the others, which have none). PREFIX: subdirectory WordPress is
installed in. OTHER: another product under the same paths. CATCHALL: every path answers the same page that echoes
the raw query. INACTIVE (captchelfie): the plugin's files are there but it is not activated.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from html import escape
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("MODE") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "catch")
PREFIX = os.environ.get("PREFIX", "")
OTHER = os.environ.get("OTHER")
CATCHALL = os.environ.get("CATCHALL")
INACTIVE = os.environ.get("INACTIVE")
SELFIE = "captchelfie-captcha-by-selfie"

# slug, readme name, readme title, stable tag line when vulnerable, when patched (as in the official packages)
PLUGINS = {
    "catch": ("catch-duplicate-switcher", "README.txt", "Catch Duplicate Switcher", "Stable tag: trunk", "Stable tag: 2.2"),
    "captchelfie": (SELFIE, "readme.txt", "Captchelfie - Captcha by Selfie", "Stable tag: 1.0.7", "Stable tag: 1.0.8"),
    "causes": ("causes", "readme.txt", "Causes - Donation Plugin", "Stable Tag : 1.0.01", "Stable Tag : 1.0.2"),
    "cbx": ("cbxwpsimpleaccounting", "readme.txt", "CBX Accounting & Bookkeeping", "Stable tag: 1.3.14", "Stable tag: 1.3.15"),
    "cf7": ("cf7-cc-avenue-add-on", "readme.txt", "Contact Form 7 - CCAvenue Add-on", "Stable tag: 1.0", "Stable tag: 1.1"),
}


def readme():
    slug, name, title, old, new = PLUGINS[PRODUCT]
    if OTHER:
        title = "Bookstore"
    text = f"=== {title} ===\n{old if VULN else new}\n\n== Changelog ==\n\n"
    if PRODUCT == "catch":
        if not VULN:
            text += "= 2.2 (Released: May 28, 2026) =\n* Security\n\n"
        text += "= 2.1 (Released: May 12, 2025) =\n* Compatibility\n\n= 2.0 (Released: April 16, 2024) =\n* Compatibility\n"
    return text


def home(query):
    tag = parse_qs(query).get("captchelfie", [""])[0]
    if not tag or INACTIVE or OTHER:
        return "<html><head><title>Blog</title></head><body>Blog</body></html>"
    # WordPress slashes request quotes before the plugin prints them
    shown = tag.replace('"', '\\"') if VULN else escape(tag)
    return ('<html><head>\n<meta property="og:image" content="http://blog/wp-content/plugins/'
            f'{SELFIE}/img.php?captchelfie={shown}" />\n</head><body>Blog</body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        slug, name = PLUGINS[PRODUCT][:2]
        if CATCHALL:
            self._send(200, f"<html><body>{unquote(url.query)}</body></html>")
        elif url.path == f"{PREFIX}/wp-content/plugins/{slug}/{name}":
            self._send(200, readme(), "text/plain")
        elif PRODUCT == "captchelfie" and url.path == f"{PREFIX}/":
            self._send(200, home(url.query))
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
