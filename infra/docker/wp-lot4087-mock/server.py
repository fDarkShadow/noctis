#!/usr/bin/env python3
"""WordPress plugin pages for CVE-2024-11721, -12312, -4185 and -4441.

WPL_PRODUCT: frontend-admin | print-science-designer | email-verification | xml-sitemap
WPL_MODE:    vuln (highest affected version) | patched (first fixed version)
WPL_VARIANT: "" | other (same path, another product); xml-sitemap only:
             news-only (news sitemap alone: the included file prints, then a 500) | old-title (email: 2.6.4 name) | linux (affected, the traversal does not resolve)
             | catchall (answers an OPML document to every feed request)
WPL_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

# product -> (slug, readme title, highest affected version, first fixed version)
PRODUCTS = {
    "frontend-admin": ("acf-frontend-form-element", "ACF Frontend Admin by DynamiApps", "3.24.5", "3.25.1"),
    "print-science-designer": ("print-science-designer", "Plugin Name", "1.3.152", "1.3.153"),
    "email-verification": ("emails-verification-for-woocommerce", "Customer Email Verification for WooCommerce",
                           "2.7.4", "2.7.5"),
    "xml-sitemap": ("xml-sitemap-feed", "XML Sitemap & Google News", "5.4.6", "5.4.9"),
}

PRODUCT = os.environ.get("WPL_PRODUCT", "frontend-admin")
SLUG, TITLE, AFFECTED, FIXED = PRODUCTS[PRODUCT]
VULN = os.environ.get("WPL_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPL_VARIANT", "")
PREFIX = os.environ.get("WPL_PREFIX", "")
if VARIANT == "other":
    TITLE = "Another Plugin"
ABOUT = "Another plugin." if VARIANT == "other" else "The Print Science Designer." if SLUG == "print-science-designer" else ""
if VARIANT == "old-title":
    TITLE, AFFECTED = "Email Verification for WooCommerce", "2.6.4"
README = "\ufeff=== %s ===\nStable tag: %s\n\n%s\n" % (TITLE, AFFECTED if VULN else FIXED, ABOUT)

OPML = '<?xml version="1.0"?>\n<opml version="1.0"><!-- generator="WordPress/6.5.2" --><head><title>Links</title></head><body></body></opml>\n'
SITEMAP = ('<?xml version="1.0" encoding="UTF-8"?>\n<!-- generator="XML Sitemap & Google News for WordPress" -->\n'
           '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"></sitemapindex>\n')


def feed_reply(feed):
    """Body of ?feed=<feed> on the XML Sitemap site."""
    if VARIANT == "catchall":
        return OPML + SITEMAP
    handled = "sitemap-news/"
    if not feed.startswith(handled):
        return None
    if VULN and VARIANT in ("", "news-only") and feed.endswith("/../../../../wp-links-opml"):
        return OPML + SITEMAP
    return SITEMAP


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        feed = parse_qs(url.query).get("feed", [""])[0]
        ctype, body = "text/plain", None
        if url.path == PREFIX + "/wp-content/plugins/" + SLUG + "/readme.txt":
            body = README
        elif PRODUCT == "xml-sitemap" and url.path == PREFIX + "/" and feed and VARIANT != "other":
            ctype, body = "text/xml", feed_reply(feed)
        status = 200 if body is not None else 404
        if VARIANT == "news-only" and body is not None and body.startswith(OPML):
            status, body = 500, OPML
        data = (body if body is not None else "Not found").encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
