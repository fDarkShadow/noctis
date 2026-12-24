#!/usr/bin/env python3
"""WordPress mock for one plugin (LOT2089_APP): Pipedrive and Google Sheets form integrations,
Simpler Checkout and WP Travel Engine. LOT2089_MODE picks the behaviour:
vuln, patched, other (no WordPress), and per plugin:
  nolisting  (wte)     vulnerable readme, no trip listing page
  catchall   (wte)     every trip search answers with the OPML export; fixed readme
  inactive   (simpler) vulnerable readme, order handler not running
  old        (simpler) release older than the flaw"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("LOT2089_APP", "wte")
MODE = os.environ.get("LOT2089_MODE", "patched")
DIR = os.environ.get("LOT2089_DIR", "")
NONCE = "0a1b2c3d4e"
# slug, readme file, readme title, last affected, fixed
PLUGINS = {
    "pipedrive": ("integration-for-contact-form-7-and-pipedrive", "readme.txt",
                  "Integration for Pipedrive and Contact Form 7, WPForms, Elementor, Ninja Forms", "1.2.3", "1.2.4"),
    "sheets": ("integration-for-contact-form-7-and-google-sheets", "readme.txt",
               "Integration for Google Sheets and Contact Form 7, WPForms, Elementor, Ninja Forms", "1.1.1", "1.1.2"),
    "simpler": ("simpler-checkout", "README.txt", "Simpler Checkout", "1.1.9", "1.2.0"),
    "wte": ("wp-travel-engine", "README.txt",
            "WP Travel Engine - Tour Booking Plugin - Tour Operator Software", "6.6.7", "6.6.8"),
}
SLUG, NAME, TITLE, LAST, FIXED = PLUGINS[APP]
VERSION = FIXED if MODE in ("patched", "catchall") else "0.6.5" if MODE == "old" else LAST
README = "=== " + TITLE + " ===\nContributors: noctis\nRequires at least: 5.0\nStable tag: " + VERSION + "\n"
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<head><title>Links</title></head>\n<body>\n</body>\n</opml>\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        url = urlsplit(self.path)
        if MODE == "other" or not url.path.startswith(DIR + "/"):
            return None, None
        return url.path[len(DIR):], parse_qs(url.query)

    def do_GET(self):
        path, query = self._route()
        if path == "/wp-content/plugins/" + SLUG + "/" + NAME:
            self._send(200, README, "text/plain; charset=utf-8")
        elif path == "/" and APP == "simpler" and MODE == "vuln" and "simpler_order_created" in query:
            self._send(302, "", headers=[("Location", DIR + "/checkout/order-received/")])
        elif path == "/" and APP == "wte" and MODE in ("vuln", "patched", "catchall") \
                and query.get("post_type") == ["trip"]:
            self._send(200, '<div class="wte-category-outer-wrap" data-filter-nonce="' + NONCE + '"></div>')
        elif path == "/":
            self._send(200, "<html><body>A WordPress site</body></html>")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        path, query = self._route()
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if APP != "wte" or path != "/wp-admin/admin-ajax.php" or query.get("action") != ["wte_show_ajax_result"]:
            self._send(404, "Not Found")
            return
        if form.get("nonce") != [NONCE]:
            self._send(403, '{"success":false}', "application/json")
            return
        mode = form.get("mode", ["grid"])[0]
        html = '<div class="category-main-wrap">Trip 1</div>'
        if MODE == "catchall" or (MODE == "vuln" and mode.endswith("/../wp-links-opml")):
            html = '<div class="category-main-wrap">' + OPML + "</div>"
        # PHP's json_encode escapes slashes
        body = json.dumps({"success": True, "data": {"data": html}}, separators=(",", ":")).replace("/", "\\/")
        self._send(200, body, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
