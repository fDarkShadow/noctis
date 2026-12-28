#!/usr/bin/env python3
"""WordPress mock for CVE-2025-27324, -27333, -27337, -27338 and -27343 (LOT_PRODUCT picks the plugin)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_LOT6141_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
VARIANT = os.environ.get("LOT_VARIANT", "")  # "other": not the affected plugin

# product: (readme path, vulnerable readme, later readme)
PLUGINS = {
    "track": ("/wp-content/plugins/17track/readme.txt",
        '=== Plugin Name ===\nContributors: 17TRACK\nStable tag: 1.2.10\n',
        '=== 17TRACK for WooCommerce ===\nContributors: 17track\nStable tag: 2.0.0\n'),
    "protected": ("/wp-content/plugins/protected-wp-login/readme.txt",
        '=== Protected wp-login ===\nStable tag: trunk\n\n== Changelog ==\n= 2.1 =\n* fix\n\n= 1.0 =\n* Initial release\n',
        '=== Protected wp-login ===\nStable tag: trunk\n\n== Changelog ==\n= 2.2 =\n* fix\n\n= 2.1 =\n* fix\n'),
    "fontsampler": ("/wp-content/plugins/fontsampler/readme.txt",
        '=== Plugin Name ===\nContributors: kontur\nStable tag: 0.4.14\n\nAdd a [fontsampler id=123] shortcode to any page.\n',
        '=== Plugin Name ===\nContributors: kontur\nStable tag: 0.4.15\n\nAdd a [fontsampler id=123] shortcode to any page.\n'),
    "html5video": ("/wp-content/plugins/woocommerce-html5-video/readme.txt",
        '=== WooCommerce HTML5 Video ===\n\n== Changelog ==\n\n= 1.0 =\n* first\n\n= 1.7.9 =\n* fix\n\n= 1.7.10 =\n* fix\n',
        '=== WooCommerce HTML5 Video ===\n\n== Changelog ==\n\n= 1.7.10 =\n* fix\n\n= 1.7.11 =\n* fix\n'),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if PRODUCT in PLUGINS:
            path, vuln, fixed = PLUGINS[PRODUCT]
            if urlsplit(self.path).path == path:
                if VARIANT == "other" and PRODUCT in ("track", "fontsampler"):
                    # generic title without the product marker
                    return self._send(200, "=== Plugin Name ===\nStable tag: 0.1\n")
                if VARIANT == "other":
                    return self._send(200, "=== Some Other Plugin ===\nStable tag: 0.1\n\n= 0.1 =\n")
                return self._send(200, vuln if VULN else fixed)
        return self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = parse_qs(raw)
        if PRODUCT != "listurls" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if VARIANT == "other":
            # no plugin: a page that echoes the whole request body, outside any debug output
            return self._send(200, "<p>" + raw + " " + form.get("_wpnonce", [""])[0] + "</p>"
                              # an application dumping its whole POST array
                              + f'["_wpnonce"]=> string({len(form.get("_wpnonce", [""])[0])}) "{form.get("_wpnonce", [""])[0]}"',
                              "text/html; charset=UTF-8")
        if "wp_list_urls_download" not in form or "action" not in form:
            return self._send(400, "0", "text/html; charset=UTF-8")
        token = form.get("_wpnonce", [""])[0]
        shown = token if VULN else html.escape(token)
        return self._send(200, f'string({len(token)}) "{shown}"\nAction failed. Please refresh the page and retry.',
                          "text/html; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
