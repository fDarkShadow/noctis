#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected releases, and the reflections of wpdm and sassy. patched: fixed releases, nothing reflected.
# noreflect: affected release where the page reflects nothing (cart page set, popup not loaded).
# other: another application echoing every request, with someone else's readme under each slug.
MODE = os.environ.get("LOT_MODE", "patched")
PLUGIN = os.environ.get("LOT_PLUGIN", "")

# plugin -> slug: (readme title, affected release, fixed release)
PLUGINS = {
    "cminds": {
        "cm-pop-up-banners": ("CM Pop-Up - Create engaging popups", "1.7.5", "1.7.6"),
        "cm-email-blacklist": ("CM E-Mail Registration Blacklist", "1.5.3", "1.6.6"),
        "enhanced-tooltipglossary": ("CM Tooltip Glossary", "4.3.11", "4.5.9"),
    },
    "forumwp": {"forumwp": ("ForumWP \u2013 Forum & Discussion Board", "2.1.2", "2.1.3")},
    "wpdm": {"wpdm-premium-packages": ("Premium Packages - Sell Digital Products Securely", "5.9.3", "5.9.5")},
    "sassy": {"sassy-social-share": ("Social Sharing Plugin - Sassy Social Share", "3.3.69", "3.3.70")},
    "wpib": {"woo-pdf-invoice-builder": ("WooCommerce PDF Invoice Builder, Create invoices, packing slips and more", "1.2.136", "1.2.137")},
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        for slug, (title, old, new) in PLUGINS.get(PLUGIN, {}).items():
            if path == "/wp-content/plugins/%s/readme.txt" % slug:
                if MODE == "other":
                    title = "Another Plugin"
                version = new if MODE == "patched" else old
                head = "Name: %s" if slug == "cm-email-blacklist" else "=== %s ==="
                self._send(200, head % title + "\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release\n"
                           % (version, version), "text/plain")
                return
        if MODE == "other":
            self._send(200, "<html><body>You asked for %s</body></html>" % self.path)
            return
        share = parse_qs(url.query).get("heateor_mastodon_share")
        if PLUGIN == "sassy" and share and MODE in ("vuln", "patched"):
            value = share[0] if MODE == "vuln" else ""
            self._send(200, "<input type=\"button\" onclick=\"var heateorMastodonAnchor = '%s';\">" % value)
        elif PLUGIN == "wpdm" and (path.startswith("/<") or path.startswith("/index.php/<")):
            # vuln: pretty permalinks. plain: only the /index.php/ form reaches WordPress.
            reached = path.startswith("/index.php/") == (MODE == "plain")
            cart = path if MODE in ("vuln", "plain") and reached else ""
            self._send(404, "<html><head><script>\nvar wpdmpp_cart_url = '%s';\n</script></head></html>" % cart)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
