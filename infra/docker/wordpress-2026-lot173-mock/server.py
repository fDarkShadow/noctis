#!/usr/bin/env python3
"""WordPress endpoints for the lot 173 tests (CVE-2026-87771, -87774, -87775, -14323, -84434).

LOT173_TARGET selects the plugin: pqa, confirm, cell, printcart or gravity.
MOCK_VARIANT: other (another plugin), noinject (affected readme, injection blocked),
filtered (Printcart release that filters file names but is still listed by the advisory).
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("LOT173_MODE", "patched") == "vuln"
TARGET = os.environ.get("LOT173_TARGET", "")
VARIANT = os.environ.get("MOCK_VARIANT", "")

READMES = {
    "pqa": ("product-question-and-answer", "Product Question and Answer", "1.0", "1.2.0"),
    "confirm": ("tz-weekly-radio-schedule", "Weekly Radio Schedule", "1.8.1", "1.8.2"),
    "cell": ("tz-weekly-radio-schedule", "Weekly Radio Schedule", "1.8.1", "1.8.2"),
    "printcart": ("printcart-integration", "Printcart Store - Web to Print Product Designer", "2.5.2", "2.8.6"),
}
TZ_ACTIONS = {"confirm": "tzwrs_confirm_first", "cell": "tzwrs_update_cell"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if TARGET == "gravity" and self.path == "/":
            slug = "some-other-forms" if VARIANT == "other" else "gravityforms"
            version = "3.1.0.4" if VULN else "3.1.1"
            self._send(200, f"<html><script src='/wp-content/plugins/{slug}/js/gravityforms.min.js?ver={version}'></script></html>")
            return
        if TARGET in READMES:
            slug, name, affected, fixed = READMES[TARGET]
            if self.path == f"/wp-content/plugins/{slug}/readme.txt":
                if VARIANT == "other":
                    name = "Some Other Plugin"
                version = affected if VULN else fixed
                if VARIANT == "filtered":
                    version = "2.8.5"
                self._send(200, f"=== {name} ===\nContributors: x\nStable tag: {version}\n", "text/plain")
                return
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        action = form.get("action", "")
        live = VARIANT != "other"
        if self.path != "/wp-admin/admin-ajax.php" or not live:
            self._send(400, "0")
        elif TARGET == "pqa" and action == "aspl_qa_fuction_read_more":
            found = re.search(r"UNION SELECT 1,CONCAT\(0x4e4f43544953,(\d+)\*(\d+),0x454e44\)", form.get("read", ""))
            if found and VULN and VARIANT != "noinject":
                value = int(found[1]) * int(found[2])
                self._send(200, f'<div class="aspl_qa_tab_line_main"><b>&nbsp NOCTIS{value}END</b></div>')
            else:
                self._send(200, "")
        elif action == TZ_ACTIONS.get(TARGET):
            found = re.search(r"SLEEP\((\d+)\)", form.get("week", ""))
            if found and VULN and VARIANT != "noinject":
                time.sleep(min(int(found[1]), 5))
            self._send(200, "")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
