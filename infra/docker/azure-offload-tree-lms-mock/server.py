#!/usr/bin/env python3
"""WordPress plugins of CVE-2025-22360, -22361, -22498, -22499 and -22501.

PRODUCT: azure, opentracker, lucidlms, f4 or imc. MODE: vuln (last affected version), patched (a later version; the
LucidLMS role parameter is escaped). PREFIX: subdirectory WordPress is installed in. OTHER: another product under the
same paths. VERSION_OVERRIDE: version to publish instead of the MODE one. PERMALINKS=plain: the student profile page
only answers to ?pagename=. PAGE=none: no student profile page.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MODE") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "azure")
PREFIX = os.environ.get("PREFIX", "")
OTHER = os.environ.get("OTHER")
PLAIN = os.environ.get("PERMALINKS") == "plain"
NO_PAGE = os.environ.get("PAGE") == "none"

# product: (slug, readme file, readme name, last affected, later version)
PRODUCTS = {
    "azure": ("wp-azure-offload", "readme.txt", "WP Azure offload", "2.0", "2.1"),
    "opentracker": ("opentracker-analytics", "readme.txt", "Opentracker Analytics", "1.3", "1.4"),
    "lucidlms": ("lucidlms", "README.txt", "LucidLMS", "1.0.5", "1.0.6"),
    "f4": ("f4-tree", "readme.txt", "F4 Post Tree", "1.1.18", "1.1.19"),
    "imc": ("improve-my-city", "readme.txt", "Improve My City", "1.6", "1.7"),
}
SLUG, README, NAME, AFFECTED, LATER = PRODUCTS[PRODUCT]
VERSION = os.environ.get("VERSION_OVERRIDE") or (AFFECTED if VULN else LATER)
if OTHER:
    NAME = "Bookstore"


def readme():
    if PRODUCT == "imc":
        return (f"=== {NAME} ===\nContributors: someone\nStable tag: trunk\n\n== Changelog ==\n\n"
                f"= {VERSION} =\n* Compatibility\n\n= 1.5 =\n* Editor\n")
    return f"=== {NAME} ===\nContributors: someone\nStable tag: {VERSION}\n"


def register_page(role):
    # WordPress adds magic quotes to request values; the unfixed template echoes them as they are
    value = role.replace("\\", "\\\\").replace('"', '\\"')
    if not VULN:
        value = html.escape(value)
    slug = "bookstore" if OTHER else "lucidlms"
    return (f"<html><head><link rel='stylesheet' href='{PREFIX}/wp-content/plugins/{slug}/assets/main.css' /></head>"
            f'<body><div id="register-form"><form method="post">\n<input id="role" type="hidden" tabindex="20" '
            f'size="25" value="{value}" name="role" />\n</form></div></body></html>')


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
        query = parse_qs(url.query)
        profile = (url.path == f"{PREFIX}/student-profile/" and not PLAIN) or (
            url.path == f"{PREFIX}/" and query.get("pagename") == ["student-profile"])
        if url.path == f"{PREFIX}/wp-content/plugins/{SLUG}/{README}":
            self._send(200, readme(), "text/plain")
        elif PRODUCT == "lucidlms" and profile and not NO_PAGE and query.get("action") == ["register"]:
            self._send(200, register_page(query.get("role", [""])[0]))
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
