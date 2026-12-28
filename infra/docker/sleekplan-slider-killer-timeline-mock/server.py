#!/usr/bin/env python3
"""WordPress plugins of CVE-2025-23469, -23472, -23473, -23474 and -23475: their readme.txt.

PRODUCT: sleekplan, flexo, killer, dashboard or history. MODE: vuln (last affected release), patched (a later one).
PREFIX: subdirectory WordPress is installed in. OTHER: another product's readme under the same path.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("MODE") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "sleekplan")
PREFIX = os.environ.get("PREFIX", "")
OTHER = os.environ.get("OTHER")

# product: (slug, last affected, later version)
PRODUCTS = {
    "sleekplan": ("sleekplan", "0.2.0", "1.0.0"),
    "flexo": ("flexo-slider", "1.0013", "1.0014"),
    "killer": ("killer-theme-options", "2.0", "2.1"),
    "dashboard": ("live-dashboard", "0.3.3", "0.3.4"),
    "history": ("history-timeline", "0.7.2", "0.7.3"),
}
SLUG, AFFECTED, LATER = PRODUCTS[PRODUCT]
VERSION = AFFECTED if VULN else LATER


def readme():
    if OTHER:
        return f"=== Bookstore ===\nContributors: someone\nStable tag: {VERSION}\n"
    if PRODUCT == "killer":
        newer = "" if VULN else f"{VERSION} fixes\n"
        return ("=== Killer Theme Options ===\nContributors: punitpatel\nRequires at least: 3.3\nStable tag: trunk\n\n"
                f"== Changelog ==\n1.0 initial version\n\n2.0 Advanced functionality\n{newer}\n== Screenshots ==\n")
    if PRODUCT == "history":
        return ("=== Plugin Name ===\nContributors: fireantology, heidihu\nTags: history,timeline\n"
                f"Stable tag: {VERSION}\n\nPlugin for display an history timeline based on tags.\n")
    title = {"sleekplan": "Sleekplan - User Feedback, Roadmap & Changelog", "flexo": "Flexo Slider",
             "dashboard": "Live Dashboard"}[PRODUCT]
    return f"=== {title} ===\nContributors: someone\nStable tag: {VERSION}\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlsplit(self.path).path == f"{PREFIX}/wp-content/plugins/{SLUG}/readme.txt":
            self._send(200, readme())
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
