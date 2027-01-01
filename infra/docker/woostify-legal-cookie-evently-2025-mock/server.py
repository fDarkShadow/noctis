#!/usr/bin/env python3
"""WordPress plugin mock: Woostify Sites Library, Legal Pages, WP Cookie Consent and WpEvently.

PRODUCT  plugin slug served
MODE     vuln | patched | other (no such plugin) | noreadme (vulnerable, readme hidden)
         | old (old readme layout of an affected release, no admin route) | readme_only (vulnerable readme, admin routes blocked) | catchall (every URL redirects to a login page)
PREFIX   directory WordPress lives under (default "")
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "")
MODE = os.environ.get("MODE", "patched")
PREFIX = os.environ.get("PREFIX", "")

# slug: (readme file, readme header, vulnerable version, fixed version, version source)
PRODUCTS = {
    "woostify-sites-library": ("readme.txt", "=== Woostify Sites Library ===", "1.6.2", "1.6.3", "stable"),
    "legal-pages": ("readme.txt", "\ufeff=== Legal Pages – Privacy Policy, Terms & Conditions, GDPR, CCPA, and Cookie Notice Generator ===", "1.4.6", "1.4.7", "stable"),
    "gdpr-cookie-consent": ("README.txt", "=== Cookie Banner, Cookie Consent, Consent Log, Cookie Scanner, Script Blocker (for GDPR, CCPA & ePrivacy) : WP Cookie Consent ===", "4.0.3", "4.0.4", "stable"),
    "mage-eventpress": ("readme.txt", "=== Event Booking Manager for WooCommerce – WpEvently ===", "5.0.4", "5.0.5", "changelog"),
}

# Old releases: another plugin name (WP Cookie Consent), changelog listed oldest first (WpEvently).
OLD = {
    "gdpr-cookie-consent": "=== WP Cookie Notice for GDPR, CCPA & ePrivacy Consent ===\nStable tag: 2.2.5\n",
    "mage-eventpress": "=== Event Booking Manager for WooCommerce – WpEvently ===\nStable tag: trunk\n\n== Changelog ==\n\n= 1.0.0 =\n* Initial release.\n\n= 3.7.5 =\n* Release.\n",
}

PANEL = """
            <div class="mpwem_booking_panel">
                <input type="hidden" name='mpwem_post_id' value='%s'/>
                <div class="no-ticket">Sorry, no ticket available</div>
            </div>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", location=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        readme, header, vuln, fixed, source = PRODUCTS[PRODUCT]
        if MODE == "old" and url.path == PREFIX + "/wp-content/plugins/%s/%s" % (PRODUCT, readme):
            return self._send(200, OLD[PRODUCT], "text/plain; charset=UTF-8")
        vulnerable = MODE in ("vuln", "noreadme")
        if MODE == "catchall":
            return self._send(302, "", location="http://127.0.0.1/wp-login.php?redirect_to=" + quote(self.path, safe=""))
        if url.path == PREFIX + "/wp-admin/admin-post.php" and PRODUCT == "gdpr-cookie-consent" and MODE != "other":
            # Same answer as WordPress: 400 (no handler for the action), the redirect set before it by the plugin.
            if vulnerable and query.get("page") == PRODUCT and query.get("action") == "delete" and "id" in query:
                return self._send(400, "", location="http://127.0.0.1/wp-admin/admin.php?page=gdpr-cookie-consent#data_request")
            return self._send(400, "")
        if url.path == PREFIX + "/wp-admin/admin-ajax.php":
            if PRODUCT != "mage-eventpress" or MODE == "other" or query.get("action") != "get_mpwem_ticket":
                return self._send(400, "0")
            if vulnerable:
                return self._send(200, PANEL % int(query.get("post_id", "0")))
            if MODE == "readme_only":
                return self._send(403, "Forbidden")
            return self._send(200, '{"success":false,"data":"Invalid or unpublished Event."}', "application/json")
        if url.path == PREFIX + "/wp-content/plugins/%s/%s" % (PRODUCT, readme) and MODE not in ("other", "noreadme"):
            version = fixed if MODE == "patched" else vuln
            tag = "trunk" if source == "changelog" else version
            return self._send(200, "%s\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release.\n" % (header, tag, version), "text/plain; charset=UTF-8")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
