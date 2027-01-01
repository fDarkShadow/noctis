#!/usr/bin/env python3
# Mock of three WordPress plugins (lot 6509): Advanced Linked Variations, Appointment Booking Calendar and
# WP Customize Login Page. MOCK_MODE: vuln | patched. MOCK_PRODUCT selects one plugin, MOCK_VARIANT a special case,
# MOCK_PREFIX a subfolder.
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
SLUG = os.environ.get("MOCK_PRODUCT", "appointment-booking-calendar")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")
VULN = MODE == "vuln"

README = {
    "linked-variation": ("README.txt",
        "=== Advanced Linked Variations for Woocommerce ===\nStable tag: 1.0.3\n",
        "=== Linked Variations for WooCommerce - Link Separate Products ===\nStable tag: 1.0.4\n"),
    "appointment-booking-calendar": ("README.txt",
        "=== Appointment Booking Calendar ===\nStable tag: 1.3.92\n",
        "=== Appointment Booking Calendar ===\nStable tag: 1.3.93\n"),
    "wp-customize-login-page": ("readme.txt",
        "=== WP Customize Login Page ===\nStable tag: 1.6.5\n",
        "=== WP Customize Login Page ===\nStable tag: 1.6.6\n"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "catchall":
            return self._send(200, f"<html><body>Welcome {unquote(self.path)}</body></html>")
        # "redirectall": every query string is sent back to the home page
        if VARIANT == "redirectall" and url.query:
            return self._send(302, "", headers=[("Location", "/")])
        name, affected, later = README[SLUG]
        if url.path == f"{PREFIX}/wp-content/plugins/{SLUG}/{name}":
            if VARIANT == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            # "staleread": the readme still names the affected release, the code is fixed
            return self._send(200, affected if VULN or VARIANT == "staleread" else later, "text/plain")
        if VARIANT == "other":
            return self._send(404, "Not found")
        if SLUG == "appointment-booking-calendar" and url.path == f"{PREFIX}/" and query.get("cpabc_c") == ["1"]:
            if not VULN:
                return self._send(200, "Wrong cancellation link")
            try:
                float(base64.b64decode(query.get("i", [""])[0]))
            except ValueError:
                return self._send(200, "<html><body>Home</body></html>")
            return self._send(302, "", headers=[("Location", "/")])
        if SLUG == "wp-customize-login-page" and url.path == f"{PREFIX}/wp-admin/admin-ajax.php":
            # "noexport": the export is refused, the readme is still served
            if VULN and VARIANT != "noexport" and query.get("wclp_export_options", ["0"])[0] not in ("", "0"):
                body = json.dumps({"wclp_options": {"status": 1, "bg_color": "#f1f1f1"},
                                   "wclp_toLoad_file": {"bg_img": ""}}, separators=(",", ":"))
                return self._send(200, body, "application/json")
            return self._send(400, "0")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
