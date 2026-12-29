#!/usr/bin/env python3
"""WordPress plugin mock for the lot 6332 tests.

MOCK_PRODUCT picks the plugin, MOCK_PREFIX installs WordPress in a subdirectory. MOCK_VARIANT: "other" is another
product that answers on the same paths, "noreadme" hides the readme, "escaped" escapes the reflected value.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "ninja")
PREFIX = os.environ.get("MOCK_PREFIX", "")
VARIANT = os.environ.get("MOCK_VARIANT", "")

# slug, readme title, last affected release, first fixed release
PLUGINS = {
    "ninja": ("wp-social-reviews", "WP Social Ninja - Embed Social Feeds, Customer Reviews", "3.20.3", "4.0.0"),
    "htmlforms": ("html-forms", "HTML Forms - Simple WordPress Forms Plugin", "1.6.0", "1.6.1"),
    "webauthn": ("wp-webauthn", "WP-WebAuthn", "1.3.4", "1.4.0"),
    "bettermsg": ("bp-better-messages", "Better Messages \u2013 Live Chat for WordPress", "2.10.2", "2.11.0"),
    "getnet": ("wc-checkout-getnet", "Plugin Oficial - Getnet para WooCommerce", "1.8.0", "1.8.1"),
}
SLUG, TITLE, AFFECTED, FIXED = PLUGINS[PRODUCT]
BASE = f"{PREFIX}/wp-content/plugins/{SLUG}"
VIEW = f"{BASE}/views/partials/settings/privacy-policy.php"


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

    def do_GET(self):
        url = urlsplit(self.path)
        value = parse_qs(url.query).get("page", [""])[0]
        if VARIANT == "other":
            # A catch-all that echoes the parameter and serves another product's readme.
            if url.path.endswith("readme.txt"):
                return self._send(200, "=== Other Plugin ===\nStable tag: 1.0.0\n", "text/plain")
            return self._send(200, f'<html><input value="{value}" /></html>')
        if url.path == f"{BASE}/readme.txt" and VARIANT != "noreadme":
            version = AFFECTED if VULN_MODE else FIXED
            return self._send(
                200,
                f"=== {TITLE} ===\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* Changes.\n",
                "text/plain; charset=UTF-8",
            )
        if PRODUCT == "getnet" and VULN_MODE and url.path == VIEW:
            if VARIANT == "escaped":
                value = html.escape(value)
            return self._send(
                200,
                '<div class="gnt-modal-controls">\n'
                f'<input type="hidden" name="activepost" id="activepost" value="{value}" />\n'
                '<button class="accept-policy-privacy button button-primary">Sim, eu aceito!</button>\n</div>\n',
            )
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
