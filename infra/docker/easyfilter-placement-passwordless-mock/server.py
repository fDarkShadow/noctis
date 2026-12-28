#!/usr/bin/env python3
"""WordPress-like mock for the readme of four plugins. LOT_PRODUCT: the CVE; LOT_MODE vuln|patched|other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
PRODUCT = os.environ.get("LOT_PRODUCT", "")

# product -> (slug, readme name, affected readme, later readme). Layouts copy the official packages.
READMES = {
    "CVE-2025-23788": (
        "easy-filter", "readme.txt",
        "=== Easy Filter ===\n\nContributors: ronisaha\nStable tag: 1.10\n\n== Changelog ==\n\n= 1.10 =\n",
        "=== Easy Filter ===\n\nContributors: ronisaha\nStable tag: 1.11\n\n== Changelog ==\n\n= 1.11 =\n",
    ),
    "CVE-2025-23790": (
        "easy-code-placement", "readme.txt",
        "\ufeff=== Plugin Name ===\r\nContributors: wassereimer\r\nStable tag: 18.11\r\n\r\n= 18.11 =\r\n",
        "\ufeff=== Plugin Name ===\r\nContributors: wassereimer\r\nStable tag: 18.12\r\n\r\n= 18.12 =\r\n",
    ),
    "CVE-2025-23792": (
        "passwordless-wp", "readme.md",
        "=== Passwordless WP - Login with your glance or fingerprint ===\nContributors: wpbusters\n"
        "Stable tag: trunk\n\n== Changelog ==\n\nv1.1.6\n* RS support without gmp\n\nv1.1.3\n",
        "=== Passwordless WP - Login with your glance or fingerprint ===\nContributors: wpbusters\n"
        "Stable tag: trunk\n\n== Changelog ==\n\nv1.1.7\n* Fix\n\nv1.1.6\n",
    ),
    "CVE-2025-23798": (
        "mass-messaging-in-buddypress", "readme.txt",
        "=== Mass Messaging in BuddyPress ===\nContributors: ElbowRobo\nStable tag: 2.2.1\n\n= 2.2.1 =\n",
        "=== Mass Messaging in BuddyPress ===\nContributors: ElbowRobo\nStable tag: 2.2.2\n\n= 2.2.2 =\n",
    ),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if PRODUCT in READMES:
            slug, name, old, new = READMES[PRODUCT]
            if self.path == "/wp-content/plugins/%s/%s" % (slug, name):
                if MODE == "other":
                    return self._send(200, "=== Some Other Plugin ===\nStable tag: 1.0\n")
                return self._send(200, old if MODE == "vuln" else new)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
