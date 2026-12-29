#!/usr/bin/env python3
"""WordPress plugin readme mock for the lot 6359 tests.

MOCK_PRODUCT picks the plugin, MOCK_PREFIX installs WordPress in a subdirectory. MOCK_VARIANT "other" answers the same
paths with another product's readme. The readme layouts follow the published packages; the patched mode announces a
later, imaginary release.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "shabat")
PREFIX = os.environ.get("MOCK_PREFIX", "")
VARIANT = os.environ.get("MOCK_VARIANT", "")

# slug, readme of the affected release, readme of a later release
PLUGINS = {
    "shabat": (
        "shabat-keeper",
        "=== Shabat Keeper ===\nStable tag: 0.4\n\n== Changelog ==\n= 0.4.4 =\n- Changes.\n\n= 0.4 =\n- Changes.\n",
        "=== Shabat Keeper ===\nStable tag: 0.4.5\n\n== Changelog ==\n= 0.4.5 =\n- Changes.\n",
    ),
    "mg": (
        "mg-advancedoptions",
        "=== MG AdvancedOptions ===\nStable tag: 1.4\n\n**Changelog:**\n\n* v1.4 - Change Plugin Folder\n",
        "=== MG AdvancedOptions ===\nStable tag: 1.5\n\n**Changelog:**\n\n* v1.5 - Changes.\n",
    ),
    "lesson": (
        "lesson-plan-book",
        "=== Lesson Plan Book ===\nStable tag: 1.2\n\n== Changelog ==\n= 1.3 =\n* Changes.\n",
        "=== Lesson Plan Book ===\nStable tag: 1.4\n\n== Changelog ==\n= 1.4 =\n* Changes.\n",
    ),
    "csv": (
        "csv-sumotto",
        "\ufeff=== CSV Sumotto===\nStable tag: trunk\n\n== Description ==\nTables from CSV files.\n",
        "\ufeff=== CSV Sumotto===\nStable tag: 1.1\n\n== Description ==\nTables from CSV files.\n",
    ),
    "topfin": (
        "top-position-google-finance",
        "=== Plugin Name ===\nStable tag: 0.1\n\nTop Position Google Finance is a wordpress plugin for quotes.\n",
        "=== Plugin Name ===\nStable tag: 0.2\n\nTop Position Google Finance is a wordpress plugin for quotes.\n",
    ),
}
SLUG, AFFECTED, LATER = PLUGINS[PRODUCT]
README = f"{PREFIX}/wp-content/plugins/{SLUG}/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if VARIANT == "other" and path.endswith("readme.txt"):
            return self._send(200, "=== Other Plugin ===\nStable tag: 0.1\n")
        if path == README:
            return self._send(200, AFFECTED if VULN_MODE else LATER)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
