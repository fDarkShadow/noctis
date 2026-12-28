#!/usr/bin/env python3
"""WordPress mock for the CVE-2025-0924/0953/0957/1039/10313 feeds (MOCK_PRODUCT = plugin slug).

MOCK_MODE: vuln | patched. MOCK_VARIANT: "" | other (WordPress without the plugin) | catchall (same 200 page for
everything) | warnings (PHP notices before the AJAX reply) | inactive (files present, plugin not loaded)
| trunk (readme with "Stable tag: trunk").
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "wp-security-audit-log")
FIXED = os.environ.get("MOCK_MODE", "patched") == "patched"
VARIANT = os.environ.get("MOCK_VARIANT", "")

# slug: (readme title, affected version, fixed version)
PRODUCTS = {
    "wp-security-audit-log": ("WP Activity Log", "5.2.2", "5.3.0"),
    "smtp-sendinblue": ("SMTP for Sendinblue - YaySMTP", "1.2", "1.3"),
    "smtp-amazon-ses": ("SMTP for Amazon SES - YaySMTP", "1.7.1", "1.8"),
    "lenix-elementor-leads-addon": ("Lenix Elementor Leads addon", "1.8.2", "1.8.3"),
    "find-and-replace-content": ("Find And Replace content for WordPress", "1.1", "1.1"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if VARIANT == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        url = urlsplit(self.path)
        title, old, new = PRODUCTS[PRODUCT]
        version = new if FIXED else old
        # releases up to 1.5 of the Lenix add-on: "Stable tag: trunk", version only in the changelog
        stable = "trunk" if VARIANT == "trunk" else version
        if VARIANT == "trunk" and not FIXED:
            version = "1.5"
        present = VARIANT != "other"
        if present and url.path == f"/wp-content/plugins/{PRODUCT}/readme.txt":
            return self._send(200, f"=== {title} ===\nStable tag: {stable}\n\n== Changelog ==\n\n= {version} =\n", "text/plain")
        if url.path == "/wp-admin/admin-ajax.php":
            action = parse_qs(url.query).get("action", [""])[0]
            loaded = present and VARIANT != "inactive" and not FIXED
            if loaded and PRODUCT == "find-and-replace-content" and action == "far_admin_ajax_fun":
                notice = "<br />\n<b>Warning</b>: Undefined array key \"find_text\"<br />\n" if VARIANT == "warnings" else ""
                return self._send(200, notice + '{"tablehtml":null}', "application/json")
            return self._send(400, "0")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
