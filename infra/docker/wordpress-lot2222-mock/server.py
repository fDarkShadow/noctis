#!/usr/bin/env python3
"""WordPress plugin readme.txt pages for the lot 2222 version tests.

LOT2222_MODE is "<state>-<plugin>": vuln (last affected release), patched (fixed release),
other (another plugin's readme with a lower version at the same path) or empty (empty readme,
as shipped by the fixed HubSpot release).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

PLUGINS = {
    "cc": ("gf-constant-contact", "Gravity Forms Constant Contact", "1.1.2", "1.1.3"),
    "hs": ("gf-hubspot", "Gravity Forms HubSpot", "1.2.6", "1.2.9"),
    "sf": ("gf-salesforce-crmperks", "CRM Perks Integration for Gravity Forms and Salesforce", "1.5.1", "1.5.2"),
    "at": ("atarim-visual-collaboration", "Visual Website Collaboration, Feedback & Project Management - Atarim", "4.2.1", "4.2.2"),
}

STATE, KEY = os.environ.get("LOT2222_MODE", "patched-cc").split("-", 1)
SLUG, TITLE, OLD, NEW = PLUGINS[KEY]


def readme():
    if STATE == "empty":
        return ""
    title, version = TITLE, OLD if STATE == "vuln" else NEW
    if STATE == "other":
        title, version = "Some Other Plugin", "1.0.0"
    return (f"=== {title} ===\r\nContributors: vendor\r\nRequires at least: 3.8\r\n"
            f"Stable tag: {version}\r\nLicense: GPLv3\r\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == f"/wp-content/plugins/{SLUG}/readme.txt"
        body = (readme() if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
