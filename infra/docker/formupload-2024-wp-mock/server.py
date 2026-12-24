#!/usr/bin/env python3
"""WordPress sites for the DHVC Form, Ultimate Gift Card, WHMpress and Post Grid tests.

WP_PRODUCT: dhvc | giftcard | whmpress | postgrid. WP_MODE: vuln | patched.
WP_VARIANT: "" (readme), assets (no readme, ?ver= on the home page), libs (no readme, only libraries),
other (another product), noinc (WHMpress: vulnerable version, include not reachable),
catchall (WHMpress: every include request answers the OPML), noexec (upload served as source),
blocked (upload never served), revision (WHMpress older release with a revision, under /blog).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("WP_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WP_PRODUCT", "")
VARIANT = os.environ.get("WP_VARIANT", "")

# slug, readme header, vulnerable version, fixed version, product assets
PRODUCTS = {
    "dhvc": ("dhvc-form", "DHVC Form", "2.4.7", "2.4.8", ["assets/js/dhvc-form.min.js", "assets/css/dhvc-form.min.css"]),
    "giftcard": ("woocommerce-ultimate-gift-card", "WooCommerce Ultimate Gift Card", "2.9.2", "2.9.3",
                 ["public/js/mwb_wgm-public.js", "public/css/mwb_wgm-public.css"]),
    "whmpress": ("whmpress", "WHMpress", "6.3-revision-0", "6.3-revision-1", ["js/whmpress.js"]),
    "postgrid": ("post-grid", "Post Grid and Gutenberg Blocks - ComboBlocks", "2.3.3", "2.3.4", []),
}
SLUG, TITLE, V_VULN, V_FIXED, ASSETS = PRODUCTS.get(PRODUCT, ("none", "None", "1.0.0", "1.0.0", []))
VERSION = V_VULN if VULN else V_FIXED
OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n<head><title>Links for Lab</title></head>\n'
        "<body>\n</body>\n</opml>\n")
UPLOADS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if VARIANT == "revision":
            if path == "/":
                return self._send(200, '<html><script src="/blog/wp-content/plugins/%s/js/whmpress.js"></script></html>' % SLUG)
            if path == "/blog/wp-content/plugins/%s/readme.txt" % SLUG:
                version = "5.9-revision-2" if VULN else "6.3-revision-1"
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, version), "text/plain")
            return self._send(404, "Not found")
        if VARIANT == "other":
            if path.endswith("/readme.txt"):
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n", "text/plain")
            return self._send(200, "<html><body>A blog</body></html>")
        m = re.match(r"^/wp-content/uploads/mwb_browse/([\w.-]+)$", path)
        if m and m.group(1) in UPLOADS:
            if VARIANT == "blocked":
                return self._send(403, "Forbidden")
            data = UPLOADS[m.group(1)]
            if VARIANT == "noexec":
                return self._send(200, data, "text/plain")
            calc = re.search(rb"'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'; @unlink\(__FILE__\)", data)
            if calc:
                del UPLOADS[m.group(1)]
                return self._send(200, "NOCTIS%dEND" % (int(calc.group(1)) * int(calc.group(2))))
        if path == "/wp-content/plugins/%s/readme.txt" % SLUG and VARIANT not in ("assets", "libs"):
            return self._send(200, "=== %s ===\nContributors: lab\nStable tag: %s\n" % (TITLE, VERSION), "text/plain")
        if path == "/":
            base = "/wp-content/plugins/%s/" % SLUG
            if VARIANT == "libs":
                tags = ['<script src="%sassets/vendor/select2.min.js?ver=2.0.1"></script>' % base,
                        '<script src="%sassets/js/sticky-kit.js?ver=1.1.3"></script>' % base]
            else:
                ver = VERSION.split("-")[0]
                tags = ['<script src="%s%s?ver=%s"></script>' % (base, a, ver) for a in ASSETS]
            return self._send(200, '<html><head><script src="/wp-includes/js/jquery.js?ver=6.6.1"></script>%s'
                                   "</head><body>Shop</body></html>" % "".join(tags))
        return self._send(404, "Not found")

    def do_POST(self):
        path, _, query = self.path.partition("?")
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if path != ("/blog" if VARIANT == "revision" else "") + "/wp-admin/admin-ajax.php" or VARIANT == "other":
            return self._send(404, "Not found")
        if PRODUCT == "giftcard" and query == "action=mwb_wgm_preview_mail":
            name = re.search(rb'name="file"; filename="([\w.-]+)"\r\nContent-Type: [^\r]*\r\n\r\n', body)
            if not name or not VULN:
                return self._send(400, "0")
            fname = name.group(1).decode()
            UPLOADS[fname] = body[name.end():body.index(b"\r\n--", name.end())]
            return self._send(200, "?mwb_wgc_preview_mail=mwb_wgm_single_page_popup&tempId=1&message=noctis&name=" + fname)
        if PRODUCT == "whmpress" and b"do=whmpress_domain_search_ajax_extended_results" in body:
            style = re.search(rb"params\[style\]=([^&]*)", body)
            if style:
                if VARIANT == "catchall":
                    return self._send(200, OPML, "text/xml")
                # the plugin appends .php: wp-links-opml.php sits five levels above the include base
                if VULN and VARIANT != "noinc" and style.group(1) == b"../../../../../wp-links-opml":
                    return self._send(200, OPML, "text/xml")
            return self._send(200, "")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
