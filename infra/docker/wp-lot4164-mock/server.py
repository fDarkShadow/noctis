#!/usr/bin/env python3
# Mock for the CVE 2024 WordPress tests of lot 4164 (ARMember, ARForms, BetterDocs, Geo Controller, REHub).
# MOCK_MODE is "<state>-<product>": vuln | patched | inactive | vernum (readme only) | old (BetterDocs 3.0.0) | echo (reflects the request).
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

STATE, _, PRODUCT = os.environ.get("MOCK_MODE", "patched-none").partition("-")

README = {
    "armember": ("/wp-content/plugins/armember-membership/readme.txt",
                 "=== ARMember - Membership Plugin, Content Restriction ===\nStable tag: %s\n", "4.0.25", "4.0.27"),
    "geo": ("/wp-content/plugins/cf-geoplugin/readme.txt",
            "=== Unlimited Geo Controller ===\nStable tag: %s\n", "8.6.4", "8.6.5"),
    "betterdocs": ("/wp-content/plugins/betterdocs/README.txt",
                   "=== BetterDocs - Best Documentation, FAQ & Knowledge Base ===\nStable tag: %s\n", "3.3.3", "3.3.4"),
    "arforms": ("/wp-content/plugins/arforms-form-builder/readme.txt",
                "\ufeff=== Contact Form Plugin for WordPress - ARForms Form Builder ===\nStable tag: %s\n", "1.6.1", "1.6.2"),
    "rehub": ("/wp-content/themes/rehub-theme/style.css",
              "/*\nTheme Name: REHub theme\nAuthor: Sizam Design\nAuthor URI: https://wpsoul.com/\nVersion: %s\n*/\n", "19.6.1", "19.6.2"),
}

NONCE = "3fa1318772"
FORM = "<form><input type='text' name='arm_wp_nonce' arm_register='true' value='%s' style='display:none'></form>" % NONCE
LIST = '<div class="arm_directory_paging_container arm_directory_empty_list">No Users Found.</div>'
CRASH = "<p>There has been a critical error on this website.</p>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if PRODUCT in README and STATE != "echo":
            where, text, old, new = README[PRODUCT]
            if path == where:
                return self._send(200, text % (new if STATE == "patched" else "3.0.0" if STATE == "old" else old), "text/plain")
        if PRODUCT == "armember" and STATE in ("vuln", "patched", "echo") and path == "/login/":
            return self._send(200, FORM)
        if path == "/":
            return self._send(200, "<html><title>Home</title></html>")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        if STATE == "echo":
            return self._send(200, unquote(raw) + self.path)
        if STATE == "vernum":
            return self._send(404, "Not found")
        route = query.get("rest_route", [""])[0]
        if PRODUCT == "betterdocs" and route:
            if STATE in ("vuln", "patched") and route == "/betterdocs/v1/export-settings":
                if STATE == "patched":
                    return self._send(401, '{"code":"rest_forbidden","data":{"status":401}}', "application/json")
                return self._send(200, '{"success":true,"data":{"filename":"betterdocs-settings.json",'
                                       '"filetype":"text\\/json","download":"false"}}', "application/json")
            return self._send(404, '{"code":"rest_no_route","data":{"status":404}}', "application/json")
        if url.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        action = form.get("action", "")
        if PRODUCT == "armember" and action == "arm_directory_paging_action" and STATE in ("vuln", "patched"):
            if form.get("_wpnonce") != NONCE:
                return self._send(200, '{"type":"error","message":"nonce not found"}')
            if STATE == "patched":
                return self._send(200, "")
            if form.get("temp_data", "").startswith('O:7:"Closure"'):
                return self._send(500, CRASH)
            return self._send(200, LIST)
        if PRODUCT == "geo" and action == "cf_geoplugin_shortcode_cache" and STATE in ("vuln", "patched"):
            data = base64.b64decode(unquote(form.get("options", ""))).decode("latin-1")
            mark = re.search(r'O:9:"Exception":1:\{s:10:"\x00\*\x00message";s:\d+:"([^"]*)"', data)
            if mark:
                if STATE == "patched":
                    return self._send(500, CRASH)
                return self._send(200, "[%s Exception: %s in /var/www/html/x.php:1 no_cache]"
                                  % (form.get("shortcode", ""), mark.group(1)))
            return self._send(200, "[%s no_cache]" % form.get("shortcode", ""))
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
