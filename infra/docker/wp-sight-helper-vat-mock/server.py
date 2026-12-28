#!/usr/bin/env python3
"""WordPress mock for CVE-2024-8988, -9025, -9065 and -9189 (WP_PRODUCT picks the plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_AJAX_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WP_PRODUCT", "")
# "other": another plugin's readme; "catchall": every unknown request answers an empty 200;
# "inactive": the AJAX handler is not registered; "assets": no readme, only the add-on's own assets;
# "libs": only bundled library assets
VARIANT = os.environ.get("WP_VARIANT", "")

PLUGINS = {
    # product: (slug, readme file, readme title, announced vulnerable, announced fixed, ajax action)
    "sight": ("sight", "README.txt", "Sight – Professional Image Gallery and Portfolio", "1.1.2", "1.1.3",
              "handler_post_title"),
    # releases 4.6.1 and 4.6.2 both announce 4.5.5
    "wphelper": ("wp-helper-lite", "readme.txt", "WP Helper Premium", "4.5.5", "4.5.5", "whp_smtp_send_mail_test"),
    "vat": ("eu-vat-for-woocommerce", "readme.txt", "EU/UK VAT for WooCommerce", "2.12.12", "2.12.14",
            "exempt_vat_from_admin"),
    "peepso": ("peepso-files", "readme.txt", "PeepSo Core: File Uploads", "6.4.6.0", "6.4.6.1", None),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _unknown(self):
        if VARIANT == "catchall":
            return self._send(200, "")
        return self._send(404, "Not found")

    def do_GET(self):
        if PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        slug, readme, title, vuln, fixed, _ = PLUGINS[PRODUCT]
        version = vuln if VULN else fixed
        path = urlsplit(self.path).path
        if path == f"/wp-content/plugins/{slug}/{readme}" and VARIANT not in ("assets", "libs"):
            if VARIANT == "other":
                title = "Another Plugin"
            return self._send(200, f"=== {title} ===\nContributors: x\nStable tag: {version}\n\n"
                                   f"== Changelog ==\n\n= {version} =\n* change\n", "text/plain; charset=UTF-8")
        if path == "/" and VARIANT == "assets":
            return self._send(200, '<html><head><script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
                                   f'<script src="/wp-content/plugins/{slug}/assets/js/files.min.js?ver={version}">'
                                   "</script></head></html>")
        if path == "/" and VARIANT == "libs":
            return self._send(200, f'<html><head><script src="/wp-content/plugins/{slug}/assets/lib/swiper.min.js'
                                   '?ver=1.0.1"></script></head></html>')
        return self._unknown()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"), keep_blank_values=True)
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or PRODUCT not in PLUGINS:
            return self._unknown()
        if VARIANT == "catchall":
            return self._send(200, "")
        action = form.get("action", [""])[0]
        if action != PLUGINS[PRODUCT][5] or VARIANT == "inactive":
            return self._send(400, "0")
        if PRODUCT == "sight":
            if VULN:
                return self._send(200, "")
            return self._send(200, '{"success":false,"data":"Post not found."}', "application/json")
        if PRODUCT == "wphelper":
            if VULN:
                # no recipient: the mailer refuses the message and the handler prints nothing
                return self._send(200, "" if not form.get("email", [""])[0] else '{"status":200}')
            return self._send(200, '{"status":403,"message":"Unauthorized"}')
        if VULN:
            return self._send(200, "never")
        return self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
