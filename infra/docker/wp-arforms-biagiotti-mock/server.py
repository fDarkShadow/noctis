#!/usr/bin/env python3
"""ARForms Form Builder readme and Biagiotti Membership / theme files.

MOCK_MODE: <vuln|patched|other>-<arforms|membership|theme>
  membership: plugin readme.txt. theme: no plugin readme, plugin asset on the home page + theme style.css.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE, _, PRODUCT = os.environ.get("MOCK_MODE", "patched-arforms").partition("-")


def readme(title, version):
    return "\ufeff=== %s ===\nContributors: mock\nRequires at least: 5.0\nStable tag: %s\n\n== Description ==\nMock.\n" % (title, version)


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
        path = self.path.split("?", 1)[0]
        if PRODUCT == "arforms" and path == "/wp-content/plugins/arforms-form-builder/readme.txt":
            title = "Contact Form, Survey, Quiz & Popup Form Builder - ARForms"
            if MODE == "other":
                title = "Another Form Builder"
            return self._send(200, readme(title, "1.8.6" if MODE == "patched" else "1.7.3"))
        if PRODUCT == "membership" and path == "/wp-content/plugins/biagiotti-membership/readme.txt":
            title = "Another Membership" if MODE == "other" else "Biagiotti Membership"
            return self._send(200, readme(title, "1.1" if MODE == "patched" else "1.0.2"))
        if PRODUCT == "theme" and path == "/":
            # "other": a vulnerable-looking theme without the membership plugin.
            asset = "" if MODE == "other" else "<link rel='stylesheet' href='/wp-content/plugins/biagiotti-membership/assets/css/biagiotti-membership.min.css?ver=6.7'>"
            return self._send(200, "<html><head>%s</head><body>Shop</body></html>" % asset, "text/html; charset=utf-8")
        if PRODUCT == "theme" and path == "/wp-content/themes/biagiotti/style.css":
            version = "3.4" if MODE == "patched" else "3.3.1"
            return self._send(200, "/*\nTheme Name: Biagiotti\nAuthor: Mikado Themes\nVersion: %s\n*/\n" % version, "text/css; charset=utf-8")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
