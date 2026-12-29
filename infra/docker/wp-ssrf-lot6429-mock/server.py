#!/usr/bin/env python3
"""WordPress mock for lot 6429: ElementsCSS (CVE-2025-31796), WP Optin Wheel (CVE-2025-31824),
Activity Link Preview (CVE-2025-47548). LOT6429_VARIANT: inactive (AJAX actions not registered),
noself (the site cannot fetch itself), otherproduct, catchall."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT6429_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT6429_VARIANT", "")

READMES = {
    "css-for-elementor/README.txt": (
        "ElementsCSS Addons for Elementor (Elementor Widgets Extender & Addons)",
        "1.0.8.10" if VULN else "1.0.8.11"),
    "wp-optin-wheel/readme.txt": (
        "WP Optin Wheel - Gamified Optin Email Marketing Tool", "1.4.7" if VULN else "1.4.8"),
    "activity-link-preview-for-buddypress/readme.txt": (
        "Wbcom Designs - Activity Link Preview For BuddyPress", "1.4.4" if VULN else "1.6.0"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _catchall(self):
        return self._send(200, '{"success":true,"data":"Successfully subscribed to Mailchimp list!"} '
                          + self.path + " WordPress wp-content", "text/html")

    def do_GET(self):
        if VARIANT == "catchall":
            return self._catchall()
        path = urlsplit(self.path).path
        for suffix, (name, version) in READMES.items():
            if path == "/wp-content/plugins/" + suffix:
                if VARIANT == "otherproduct":
                    name = "Contact Form 7"
                return self._send(200, f"=== {name} ===\nStable tag: {version}\n", "text/plain")
        return self._send(404, "Not found", "text/html")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode("utf-8", "replace")
        if VARIANT == "catchall":
            return self._catchall()
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or VARIANT in ("inactive", "otherproduct"):
            return self._send(400, "0", "text/html")
        form = {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}
        me = urlsplit("//" + self.headers.get("Host", "")).hostname
        action = form.get("action")
        if action == "cssfe_subscribe_form":
            return self._subscribe(form, me)
        if action == "bp_activity_parse_url_preview":
            return self._preview(form, me)
        return self._send(400, "0", "text/html")

    def _subscribe(self, form, me):
        # Like the plugin: the server name is what follows the first hyphen of the key.
        parts = form.get("api_key", "").split("-")
        server = urlsplit("https://" + (parts[1] if len(parts) > 1 else "us1"))
        fetched = VULN and VARIANT != "noself" and server.hostname == me and server.port != 1
        if fetched:
            return self._send(200, '{"success":true,"data":"Successfully subscribed to Mailchimp list!"}')
        return self._send(200, '{"success":false,"data":"Failed to subscribe to Mailchimp list."}')

    def _preview(self, form, me):
        if not VULN:
            return self._send(400, "0", "text/html")
        url = urlsplit(form.get("url", ""))
        if not url.scheme or not url.hostname:
            return self._send(200, json.dumps({"error": "URL is not valid."}, separators=(",", ":")))
        if VARIANT != "noself" and url.hostname == me and url.path == "/wp-login.php":
            title = "Log In \u2039 Lab \u2014 WordPress"
            return self._send(200, json.dumps({"title": title, "description": title, "error": ""},
                                              separators=(",", ":")))
        return self._send(200, '{"error":"Sorry! preview is not available right now. Please try again later."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
