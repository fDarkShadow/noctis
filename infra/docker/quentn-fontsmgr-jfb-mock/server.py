#!/usr/bin/env python3
"""WordPress plugin mock for CVE-2026-2468 (Quentn WP), CVE-2026-1800 (Fonts Manager) and CVE-2026-4373
(JetFormBuilder). LOT303_APP picks the plugin, LOT303_MODE the vulnerable or fixed release."""
import base64
import json
import os
import re
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

APP = os.environ.get("LOT303_APP", "quentn")
VULN = os.environ.get("LOT303_MODE", "patched") == "vuln"
OTHER = os.environ.get("LOT303_OTHER") == "1"
UNRESTRICTED = os.environ.get("LOT303_UNRESTRICTED") == "1"
NO_TABLE = os.environ.get("LOT303_NO_TABLE") == "1"

# (slug, readme title, vulnerable release, later release; Fonts Manager has no fixed release)
PLUGINS = {
    "quentn": ("quentn-wp", "Quentn WP", "1.2.12", "1.2.13"),
    "fonts": ("fonts-manager-custom-fonts", "Fonts Manager | Custom Fonts", "1.2", "1.3"),
    "jfb": ("jetformbuilder", "JetFormBuilder \u2014 Dynamic Blocks Form Builder", "3.5.6.2", "3.5.6.3"),
}
SLUG, TITLE, OLD, NEW = PLUGINS[APP]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _sleep_from_cookie(self):
        morsel = SimpleCookie(self.headers.get("Cookie", "")).get("qntn_wp_access")
        if not morsel:
            return
        try:
            access = json.loads(base64.b64decode(unquote(morsel.value)))["access"]
        except (ValueError, KeyError, TypeError):
            return
        for emails in access.values():
            for email in emails:
                match = re.search(r"'\) UNION SELECT 1,2,3 FROM DUAL WHERE SLEEP\((\d)\)", email)
                if match:
                    time.sleep(int(match.group(1)))

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == f"/wp-content/plugins/{SLUG}/readme.txt" and not OTHER:
            version = OLD if VULN else NEW
            self._send(200, f"\ufeff=== {TITLE} ===\nStable tag: {version}\n", "text/plain")
        elif OTHER:
            self._send(200, "<html><body>Welcome</body></html>")
        elif APP == "quentn" and "rest_route=/wp/v2/pages" in url.query:
            link = f"http://{self.headers.get('Host')}/members/".replace("/", "\\/")
            self._send(200, f'[{{"link":"{link}"}}]', "application/json")
        elif APP == "quentn" and url.path == "/members/":
            if VULN and not UNRESTRICTED:
                self._sleep_from_cookie()
            self._send(200, "<html><body><h3>Access denied</h3></body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        action = form.get("fmcfStylishFontsAction", [""])[0]
        if APP != "fonts" or OTHER or action != "fmcf_chang_selected_font":
            self._send(200, "<html><body>Welcome</body></html>")
            return
        rows = []
        font_id = form.get("fmcfIdSelectedFnt", [""])[0]
        if VULN and not NO_TABLE and re.fullmatch(r"-1 UNION SELECT CONCAT\(0x6e6f63746973,1337\*3\)", font_id):
            rows = [{"element_and_tag": "noctis4011"}]
        self._send(200, json.dumps({"fmcfAssignSelFntId": rows, "fmcfNotAssignSelFntId": rows,
                                    "fmcfAssignClsData": []}, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
