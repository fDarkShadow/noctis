#!/usr/bin/env python3
"""WordPress with one of the lot 5005 plugins (CVE-2024-32562/38744/4749/4856).

MOCK_PRODUCT: zynith | plum | emember | fsinquiry.
MOCK_VARIANT: assets (no readme, version only on the front page), libs (front page lists only
libraries and WordPress-versioned assets), noform (FS Product Inquiry page does not render its form), noajax (eMember action not answering),
other (plugin absent), catchall (every request succeeds and echoes the request).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
VARIANT = os.environ.get("MOCK_VARIANT", "")
ROUTE = "/laravel_wordpress/getPages/"

# product: (slug, readme, vulnerable version, fixed version, front page asset)
PLUGINS = {
    "zynith": ("zynith-seo", "=== Z Y N I T H SEO ===\nStable tag: %s\n", "7.4.9", "7.5.0", "assets/css/zynith.css"),
    "emember": ("wp-eMember", "=== WP eMember ===\nStable tag: %s\n", "10.3.8", "10.3.9", "css/eMember_style.css"),
    "fsinquiry": ("fs-product-inquiry", "=== FS Product Inquiry ===\nVersion: %s\nStable tag: 4.3\n", "1.1.2",
                  "1.1.3", None),
}


def escape(value):
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _front(self):
        head = '<meta name="generator" content="WordPress 5.9.3" />'
        if PRODUCT in PLUGINS and VARIANT != "other":
            slug, _, vuln, fixed, asset = PLUGINS[PRODUCT]
            base = "/wp-content/plugins/%s/" % slug
            head += "<link href='%sassets/select2/select2.css?ver=4.0.13' />" % base
            if VARIANT == "libs":
                head += "<script src='%sjs/public.js?ver=5.9.3'></script>" % base
            elif asset:
                head += "<link href='%s%s?ver=%s' />" % (base, asset, vuln if VULN else fixed)
        return "<html><head>%s</head><body>Blog</body></html>" % head

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "catchall":
            return self._send(200, unquote_plus(url.query) + ' {"pages":[ Invalid token')
        present = VARIANT != "other"
        if PRODUCT == "plum" and present and url.path == "/" and query.get("rest_route", [""])[0] == ROUTE:
            if self.headers.get("Token") == "laravel_wp_token" and self.headers.get("Platform") == "wordpress" and VULN:
                return self._send(200, json.dumps({"pages": []}), "application/json")
            return self._send(400, '{"error":true,"message":"Invalid token"}', "application/json")
        if PRODUCT == "emember" and present and url.path == "/wp-admin/admin-ajax.php":
            if query.get("action", [""])[0] == "check_name" and VARIANT != "noajax":
                field = query.get("fieldId", [""])[0]
                return self._send(200, '["%s",false,"Name not available"]' % (field if VULN else escape(field)))
            return self._send(400, "0")
        if PRODUCT in PLUGINS and present and VARIANT not in ("assets", "libs"):
            slug, readme, vuln, fixed, _ = PLUGINS[PRODUCT]
            if url.path == "/wp-content/plugins/%s/readme.txt" % slug:
                return self._send(200, readme % (vuln if VULN else fixed), "text/plain")
        if url.path == "/" and not url.query:
            return self._send(200, self._front())
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("latin-1")
        form = parse_qs(raw)
        if VARIANT == "catchall":
            return self._send(200, unquote_plus(url.query + " " + raw))
        plain = parse_qs(url.query).get("pagename", [""])[0] == "fspi-product-inquiry"
        page = url.path == "/fspi-product-inquiry/" or (url.path == "/" and plain)
        if PRODUCT == "fsinquiry" and VARIANT not in ("other", "noform") and page:
            value = form.get("_fs_product_id", [""])[0]
            # WordPress magic quotes, then the template prints the raw POST value
            value = value.replace('"', '\\"') if VULN else escape(value)
            return self._send(200, '<div class="fspi-inquiry-form"><form method="post">'
                                   '<input type="hidden" name="_fs_product_id" value="%s"></form></div>' % value)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
