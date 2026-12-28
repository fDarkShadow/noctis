#!/usr/bin/env python3
# Mock for the WordPress tests of lot 6016. LOT_PRODUCT picks the plugin, LOT_MODE vuln|patched the release.
# LOT_HANDLER: "other" (another product's readme), "catchall" (the same answer for every address),
# "noreadme" (readme.txt hidden), "nocallback" (Brevo: callback address blocked), "premium" (premium folder only).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "kadence")
HANDLER = os.environ.get("LOT_HANDLER", "")

# slug, readme title, stable tag (None: the release number), vulnerable release, fixed release
PRODUCTS = {
    "kadence": ("kadence-woocommerce-email-designer", "Kadence WooCommerce Email Designer", None, "1.5.17", "1.5.18"),
    "cleantalk": ("security-malware-firewall", "Login Security, FireWall, Malware removal by CleanTalk", None, "2.168", "2.169"),
    "unlimited": ("unlimited-elements-for-elementor", "Unlimited Elements for Elementor", "1.0", "2.0", "2.0.1"),
    "slimstat": ("wp-slimstat", "SlimStat Analytics", None, "5.3.2", "5.3.3"),
    "brevo": ("woocommerce-sendinblue-newsletter-subscription", "Brevo for WooCommerce", "trunk", "4.0.49", "4.0.50"),
}
SLUG, TITLE, TAG, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
VERSION = VULN_VERSION if VULN else FIXED_VERSION


def readme(title):
    if PRODUCT == "unlimited":
        # Headings as published for 2.0 and 2.0.1.
        entry = f"version {VERSION}: 2025-11-24 =" if VERSION == "2.0" else f"version {VERSION} 2025-11-26 ="
    elif PRODUCT == "cleantalk":
        entry = f"= {VERSION} Nov 10 2025"
    else:
        entry = f"= {VERSION} ="
    return f"=== {title} ===\nContributors: x\nStable tag: {TAG or VERSION}\n\n== Changelog ==\n\n{entry}\n* notes\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/plain; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if HANDLER == "catchall":
            if PRODUCT == "brevo":
                return self._send(200, '{"status":false}', "application/json")
            return self._send(200, f"<html><body>{TITLE} version {VERSION}</body></html>")
        url = urlsplit(self.path)
        slug = "unlimited-elements-pro" if HANDLER == "premium" else SLUG
        if url.path == f"/wp-content/plugins/{slug}/readme.txt" and HANDLER != "noreadme":
            return self._send(200, readme("Another Product" if HANDLER == "other" else TITLE))
        page = parse_qs(url.query).get("pagename")
        if (PRODUCT == "brevo" and VULN and HANDLER not in ("nocallback", "other") and url.path == "/"
                and page == ["sendinblue-callback"]):
            return self._send(404, '{"status":false}', "application/json; charset=UTF-8")
        return self._send(404, "<html><body>Page not found</body></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
