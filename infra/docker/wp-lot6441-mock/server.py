#!/usr/bin/env python3
"""Mock of five WordPress plugins (WP_PRODUCT), vulnerable or patched (WP_STATE).

WP_MODE: "" (the plugin), "other" (another plugin), "catchall" (every URL answers the same),
"hidden" (no readme), "nosite" (ReviewX not connected), "legacy" (ReviewX 2.1.x export), "blocked" (PowerBI test page filtered), "noform" (ElementInvader without a
published form), "assets" (version only readable from the home page stylesheets).
"""
import json
import os
import random
import string
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "reviewx")
MODE = os.environ.get("WP_MODE", "")
VULN = os.environ.get("WP_STATE", "patched") == "vuln"
NONCE = "0123456789"
TOKENS = set()

# slug, readme file, readme title, vulnerable version, fixed version
PLUGINS = {
    "reviewx": ("reviewx", "README.txt", "ReviewX - Product Reviews for WooCommerce", "2.2.12", "2.3.0"),
    "pbi": ("embed-power-bi-reports", "readme.txt", "PowerBI Embed Reports", "1.2.0", "1.2.1"),
    "oauth": ("miniorange-login-with-eve-online-google-facebook", "readme.txt",
              "OAuth Single Sign On - SSO (OAuth Client)", "6.26.14", "6.26.15"),
    "felan": ("felan-framework", "readme.txt", "Felan Framework", "1.1.4", "1.1.5"),
    "ei": ("elementinvader-addons-for-elementor", "README.txt", "ElementInvader Addons for Elementor",
           "1.4.0", "1.4.1"),
}
SLUG, README, TITLE, OLD, NEW = PLUGINS[PRODUCT]
VERSION = OLD if VULN else NEW

PBI_PAGE = ('<div><table class="mo-ms-tab-content-app-config-table"><tr><td><h2><span style="color:red;">'
            'Test Configuration failed</span></h2></td></tr><tr><td>Error:</td><td>EmptyUPN</td></tr></table></div>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json; charset=UTF-8")

    def _form_page(self):
        token = "".join(random.choice(string.ascii_letters) for _ in range(32))
        TOKENS.add(token)
        return ('<form class="elementinvader_addons_for_elementor_f"><input type="hidden" name="element_id" value="1">'
                f'<input type="hidden" name="eli_token" value="{token}">'
                f'<input type="hidden" id="eli_nonce" name="eli_nonce" value="{NONCE}" /></form>')

    def _catchall(self):
        if PRODUCT == "reviewx":
            self._json(404, {"status": "ERROR", "code": 40400, "message": "File not found for post_type: noctis000"})
        elif PRODUCT == "ei" and self.command == "POST":
            self._json(200, {"code": "invalid_form", "message": "There is something wrong."})
        elif PRODUCT == "ei":
            self._send(200, self._form_page())
        else:
            self._send(200, PBI_PAGE)

    def do_GET(self):
        if MODE == "catchall":
            return self._catchall()
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "other":
            if url.path.endswith(("/readme.txt", "/README.txt")):
                return self._send(200, "=== Hello Dolly ===\nStable tag: 1.0.0\n", "text/plain")
            return self._send(200, "<html><body>Just another WordPress site</body></html>")
        if url.path == f"/wp-content/plugins/{SLUG}/{README}":
            if MODE in ("hidden", "assets"):
                return self._send(404, "Not found")
            return self._send(200, f"=== {TITLE} ===\nStable tag: {VERSION}\n", "text/plain")
        route = query.get("rest_route", [""])[0]
        if PRODUCT == "reviewx" and route == "/reviewx/api/v1/synced/data":
            if VULN and MODE == "legacy":  # 2.1.5 - 2.1.9: post_type ignored, shop export always sent
                self.send_response(200)
                self.send_header("Content-Type", "application/jsonl")
                self.send_header("Content-Disposition", 'attachment; filename="shop-bulk-data.jsonl"')
                self.send_header("Content-Length", "3")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(b"{}\n")
                return None
            if VULN and MODE != "nosite":
                kind = query.get("post_type", ["product"])[0]
                return self._json(404, {"status": "ERROR", "code": 40400,
                                        "message": "File not found for post_type: " + kind})
            return self._json(401, {"code": "rest_forbidden", "data": {"status": 401}})
        if url.path in ("/", "/contact/"):
            if PRODUCT == "pbi" and VULN and MODE != "blocked" and query.get("option") == ["testUser"]:
                return self._send(200, PBI_PAGE)
            if PRODUCT == "ei" and MODE != "noform":
                return self._send(200, self._form_page())
            if PRODUCT in ("oauth", "felan"):
                css = "css/style_login_widget.min.css" if PRODUCT == "oauth" else "assets/css/main.css"
                return self._send(200, f'<link rel="stylesheet" href="/wp-content/plugins/{SLUG}/{css}?ver={VERSION}">')
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found")

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace")).items()}
        if MODE == "catchall":
            return self._catchall()
        if PRODUCT != "ei" or MODE in ("other", "noform") or urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(400, "0")

        def refuse(message):
            self._json(200, {"results": "", "code": "invalid_form", "message": message, "success": False})

        if form.get("eli_nonce") != NONCE:
            return refuse("Security check failed. Please reload the page and try again.")
        if form.get("eli_token") not in TOKENS:
            return refuse("Security check failed. Please reload the page and try again.(Token)")
        TOKENS.discard(form["eli_token"])
        if not VULN and "mail_data_from_email" in form:
            return refuse('Security check failed. Please disable fields "mail_data_from_email,mail_data_from_name"')
        refuse("There's something wrong. The form is invalid.")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
