#!/usr/bin/env python3
"""WordPress site with one of the lot 6122 plugins (CVE-2025-25118/25119/25124/25127/25129).

LOT_PRODUCT picks the plugin slug. vuln mode serves an affected readme, patched mode a later one.
Contact Us By Lord Linus also writes the posted message back into its form (escaped when patched).
LOT_CASE=other   the readme at that path is another plugin's.
LOT_CASE=page    the form is on an inner page only, found through the page search.
LOT_CASE=noform  affected release, form on no public page.
"""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "wpoptin")
CASE = os.environ.get("LOT_CASE", "")

# slug: (readme file, title, contributors, affected release, later release)
PLUGINS = {
    "wpoptin": ("README.txt", "WPOptin - AI-Powered Top Bars, PopUps & Lead Generation", "maltathemes, wpoptin", "2.0.8", "2.0.9"),
    "woo-oscommerce-sync": ("readme.txt", "Woocommerce osCommerce Sync", "alexwing,dave111223", "2.0.20", "2.0.21"),
    "fb-status-updater": ("readme.txt", "Status Updater", "devu", "1.9.1", "1.9.3"),
    "contact-us-by-lord-linus": ("readme.txt", "Plugin Name", "lordlinus", "2.6", "2.7"),
    "callback-request": ("readme.txt", "Callback Request", "joeybdesign", "1.4", "1.5"),
}
FILE, TITLE, AUTHORS, OLD, NEW = PLUGINS[PRODUCT]
FORM = "contact-us-by-lord-linus"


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
        path, _, query = self.path.partition("?")
        if path == f"/wp-content/plugins/{PRODUCT}/{FILE}":
            title, authors = ("Another Plugin", "someone") if CASE == "other" else (TITLE, AUTHORS)
            ver = OLD if VULN else NEW
            self._send(200, f"=== {title} ===\nContributors: {authors}\nTags: facebook, contact form\n"
                       f"Stable tag: {ver}\n\n== Changelog ==\n\n= {ver} =\n* change\n", "text/plain")
        elif PRODUCT == FORM and path == "/" and "rest_route=" in query:
            self._send(200, "[]" if CASE == "noform" else '[{"id":5}]', "application/json")
        elif path == "/":
            self._send(200, "<html><body>Home</body></html>")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        path, _, query = self.path.partition("?")
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if PRODUCT != FORM or path != "/":
            self._send(404, "Not found", "text/plain")
            return
        has_form = CASE != "noform" and (CASE != "page" or query == "page_id=5")
        msg = parse_qs(data).get("cuf_msg", [""])[0]
        if not VULN:
            msg = escape(msg)
        form = (f'<textarea name="cuf_msg" id="cuf_msg" class="cuf_textarea" cols="50" rows="10">{msg}</textarea>'
                if has_form else "")
        self._send(200, f"<html><body>{form}</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
