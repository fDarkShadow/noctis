#!/usr/bin/env python3
"""Version files of the Golo, Civi and Altair themes and the Paid Member Subscriptions plugin."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GCAP_MODE", "patched")  # vuln | patched | other
PREFIX = os.environ.get("GCAP_PREFIX", "")
THEMES = {"golo": ("Golo", "1.6.10", "1.6.11"), "civi": ("Civi", "2.1.4", "2.1.7"), "altair": ("Altair", "5.2.4", "5.2.5")}


def pick(vuln, patched):
    return patched if MODE == "patched" else vuln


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
        for slug, (name, vuln, patched) in THEMES.items():
            if self.path == f"{PREFIX}/wp-content/themes/{slug}/style.css":
                title = f"{name}logy Magazine" if MODE == "other" else name
                return self._send(200, f"/*\nTheme Name: {title}\nVersion: {pick(vuln, patched)}\n*/\n", "text/css")
        if self.path == f"{PREFIX}/wp-content/plugins/paid-member-subscriptions/readme.txt":
            title = "Simple Newsletter" if MODE == "other" else "Membership Plugin - Paid Member Subscriptions"
            return self._send(200, f"=== {title} ===\nStable tag: {pick('2.13.7', '2.13.8')}\n")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
