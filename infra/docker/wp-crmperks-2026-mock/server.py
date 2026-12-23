#!/usr/bin/env python3
"""CRM Perks form integrations mock: one plugin (CRMPERKS_PLUGIN), vuln, patched or other (none)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PLUGINS = {
    "cf7-zendesk": ("WP Zendesk for Contact Form 7, WPForms, Elementor, Formidable and Ninja Forms", "1.1.4", "1.1.5"),
    "cf7-constant-contact": ("Integration for Constant Contact and Contact Form 7, WPForms, Elementor, Ninja Forms", "1.1.6", "1.1.7"),
    "cf7-hubspot": ("Integration for HubSpot and Contact Form 7, WPForms, Elementor, Ninja Forms", "1.3.7", "1.3.8"),
    "cf7-mailchimp": ("Integration for Mailchimp and Contact Form 7, WPForms, Elementor, Ninja Forms ", "1.1.8", "1.1.9"),
}
MODE = os.environ.get("CRMPERKS_MODE", "patched")
DIR = os.environ.get("CRMPERKS_DIR", "")
SLUG = os.environ.get("CRMPERKS_PLUGIN", "cf7-zendesk")
TITLE, LAST, FIXED = PLUGINS[SLUG]
FILE = "/wp-content/plugins/" + SLUG + "/readme.txt"
README = ("=== " + TITLE + " ===\nContributors: crmperks\nRequires at least: 3.8\nStable tag: "
          + (FIXED if MODE == "patched" else LAST) + "\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "other" and self.path.split("?")[0] == DIR + FILE:
            self._send(200, README)
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
