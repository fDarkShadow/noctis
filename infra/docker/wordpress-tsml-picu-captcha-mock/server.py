#!/usr/bin/env python3
"""WordPress mock for 12 Step Meeting List, picu, reCaptcha by BestWebSoft and readme-only plugin checks.

WPX_PLUGIN: tsml | picu | captcha | wcpt | rsvpmaker    WPX_VERSION: release announced by the readme
WPX_MODE:   vuln | patched | blocked (probes answer 403) | noform (captcha on no login page)
            | catchall (every request gets the same download / page)
WPX_PREFIX: installation directory, such as /wordpress
WPX_README: "blocked" answers 403 on the readme
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PLUGIN = os.environ.get("WPX_PLUGIN", "tsml")
MODE = os.environ.get("WPX_MODE", "patched")
VERSION = os.environ.get("WPX_VERSION", "1.0.0")
PREFIX = os.environ.get("WPX_PREFIX", "")
README_BLOCKED = os.environ.get("WPX_README", "") == "blocked"

READMES = {
    "tsml": ("12-step-meeting-list", "readme.txt", "12 Step Meeting List"),
    "picu": ("picu", "readme.txt", "picu - Online Photo Proofing Gallery"),
    "captcha": ("google-captcha", "readme.txt", "reCaptcha by BestWebSoft"),
    "wcpt": ("wc-product-table-lite", "readme.txt", "WooCommerce Product Table Lite"),
    "rsvpmaker": ("rsvpmaker", "README.txt", "RSVPMaker"),
}
PROOF = '# Selection summary for "".\n\n* * *\n\nSelected images:\n\n'
FORMS = {"": "loginform", "lostpassword": "lostpasswordform", "register": "registerform"}
WIDGET = '<div class="gglcptch gglcptch_v2"><div class="gglcptch_recaptcha"></div></div>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _download(self):
        self._send(200, PROOF, "application/download",
                   [("Content-Disposition", 'attachment; filename="selection-.txt"')])

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall" and PLUGIN == "picu" and "picu-download" in query:
            return self._download()
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        slug, readme, title = READMES[PLUGIN]
        if path == f"/wp-content/plugins/{slug}/{readme}":
            if README_BLOCKED:
                return self._send(403, "Forbidden")
            tag = "trunk" if PLUGIN == "wcpt" else VERSION
            return self._send(200, f"=== {title} ===\nStable tag: {tag}\n\n== Changelog ==\n\n"
                                   f"= {VERSION} (18th November '24) =\n* Fixes\n\n= 1.0 =\n* First\n", "text/plain")
        if PLUGIN == "tsml" and path == "/wp-admin/admin-ajax.php" and query.get("action") == ["tsml_info"]:
            if MODE == "blocked":
                return self._send(403, "Forbidden")
            if MODE != "vuln":
                return self._send(400, "0")
            info = {"language": "en-US", "log": [], "plugins": ["12-step-meeting-list", "akismet"],
                    "versions": {"php": "8.3.6", "tsml": VERSION, "wordpress": "6.7"}}
            return self._send(200, json.dumps(info, separators=(",", ":")), "application/json")
        if PLUGIN == "picu" and path == "/" and "picu-download" in query:
            if MODE == "blocked":
                return self._send(403, "Forbidden")
            if MODE == "vuln" and query["picu-download"] == ["picu-proof-file"]:
                return self._download()
            return self._send(200, "<html><body>Home</body></html>")
        if PLUGIN == "captcha" and path == "/wp-login.php":
            form = FORMS.get(query.get("action", [""])[0], "loginform")
            json_request = "application/json" in self.headers.get("Accept", "")
            widget = WIDGET
            if MODE == "noform" or (MODE == "vuln" and json_request):
                widget = ""
            return self._send(200, f'<html><head><link href="{PREFIX}/wp-content/plugins/google-captcha/css/login-style.css">'
                                   f'<style>#{form} .gglcptch {{}}</style></head><body><form id="{form}">{widget}</form></body></html>')
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
