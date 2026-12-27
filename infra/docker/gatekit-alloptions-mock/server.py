#!/usr/bin/env python3
"""WordPress plugin mocks of lot 4151.

LOT_PRODUCT: at | sd | aim | sslw | edd
LOT_MODE:    vuln | patched | other (no such plugin) | echo (catch-all that answers every request the same way)
             | blocked (vulnerable, but the firewall refuses the probe)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "at")
MODE = os.environ.get("LOT_MODE", "patched")

# slug, readme title, readme file, vulnerable version, fixed version
PLUGINS = {
    "at": ("agency-toolkit", "Agency Toolkit", "readme.txt", "1.0.23", "1.0.24"),
    "sd": ("simple-dashboard", "Plugin Name", "readme.txt", "2.0", "2.0"),
    "aim": ("newsletter-page-redirects", "AI Magic - SEO Content Generator & Article Writer", "README.txt", "1.0.4", "1.0.6"),
    "sslw": ("ssl-wireless-sms-notification", "SSL Wireless SMS Notification", "readme.txt", "3.6.0", "3.7.0"),
    "edd": ("edd-recent-purchases", "Easy Digital Downloads - Recent Purchases", "Readme.txt", "1.0.2", "1.0.3"),
}
SLUG, TITLE, README, OLD, NEW = PLUGINS[PRODUCT]

DIE = ('<!DOCTYPE html><html><head><title>WordPress &rsaquo; Error</title></head><body id="error-page">'
       '<div class="wp-die-message">alloptions is a protected WP option and may not be modified</div></body></html>')
EXPORT = '{"DashboardExtended_banner":false,"DashboardExtended_post":false,"DashboardExtended_page":false}'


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

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            return self._send(500 if PRODUCT == "at" else 200, DIE if PRODUCT == "at" else EXPORT)
        if MODE == "other":
            return self._send(404, "Not found")
        if PRODUCT == "sd" and url.path == "/" and "Download_Current_Settings" in parse_qs(url.query) and MODE in ("vuln", "blocked"):
            return self._send(200, EXPORT, "application/octet-stream")
        if url.path == "/wp-content/plugins/%s/%s" % (SLUG, README):
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, OLD if MODE in ("vuln", "blocked") else NEW), "text/plain")
        if url.path == "/":
            return self._send(200, "<html><body>mock site</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if MODE == "echo":
            return self.do_GET()
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        if PRODUCT == "aim" and self.path == "/wp-admin/admin-ajax.php":
            form = parse_qs(body, keep_blank_values=True)
            action = form.get("action", [""])[0]
            if MODE != "vuln":
                return self._send(400, "0")
            if action == "save_generate_text":
                return self._send(200, '{"success":false,"data":"Error while generating text"}', "application/json")
            if action == "save_plugin_settings" and form.get("settings", [""])[0].startswith("alloptions="):
                return self._send(200, "alloptions is a protected WP option and may not be modified")
            if action == "save_plugin_settings":
                return self._send(200, '{"success":true,"data":"Settings saved successfully"}', "application/json")
            return self._send(400, "0")
        field = {"at": "agency_toolkit_import", "sd": "Upload_Settings"}.get(PRODUCT)
        if MODE == "vuln" and field and ('name="%s"' % field) in body and "alloptions" in body:
            return self._send(500, DIE)
        self._send(200, "<html><body>mock site</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
