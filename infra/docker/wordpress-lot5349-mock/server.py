#!/usr/bin/env python3
"""WordPress mock for CVE-2024-1778/1779 (Admin side data storage for Contact Form 7),
CVE-2024-1857 (Ultimate Gift Cards for WooCommerce) and CVE-2024-1984 (Graphene theme).

LOT_APP   asds | gift | graphene
LOT_CASE  "" (normal) plus, per app:
          asds: version (admin-ajax unreachable), inactive (readme only), catchall ("0" to every action), other,
          subfolder (WordPress under /site, only the home page at /)
          gift: old (mwb_ parameter), version (preview unreachable), catchall (fragment on every path), other
          graphene: version (no protected post), other (another theme)
VULN comes from the image variant (WPLOT_MODE).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPLOT_MODE", "patched") == "vuln"
APP = os.environ.get("LOT_APP", "asds")
CASE = os.environ.get("LOT_CASE", "")

ASDS = "admin-side-data-storage-for-contact-form-7"
GIFT = "woo-gift-cards-lite"


def readme(title, version):
    return f"=== {title} ===\nContributors: noctis\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* Release.\n"


def page(head="", body="<p>Welcome</p>"):
    return f'<!DOCTYPE html><html><head><title>Lab</title>{head}</head><body>{body}</body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        getattr(self, APP)(url.path, parse_qs(url.query))

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        base = "/site" if CASE == "subfolder" else ""
        if APP == "asds" and self.path == base + "/wp-admin/admin-ajax.php" and CASE != "version":
            action = form.get("action", [""])[0]
            known = action in ("change_status", "change_bookmark") and CASE != "inactive"
            if CASE == "catchall":
                return self._send(200, "0")
            if not known:
                return self._send(400, "0")
            return self._send(200, "0") if VULN else self._send(403, "-1")
        self._send(404, "Not found", "text/plain")

    def asds(self, path, query):
        if CASE == "catchall":
            return self._send(200, "0")
        base = "/site" if CASE == "subfolder" else ""
        if path == f"{base}/wp-content/plugins/{ASDS}/readme.txt":
            title = "Another Plugin" if CASE == "other" else "Admin side data storage for Contact Form 7"
            return self._send(200, readme(title, "1.1.3" if VULN else "1.1.4"), "text/plain")
        if path == "/":
            folder = "another-plugin" if CASE == "other" else ASDS
            return self._send(200, page(f'<link href="{base}/wp-content/plugins/{folder}/inc/front/assets/css/zt-dcfcf-front-style.css">'))
        self._send(404, "Not found", "text/plain")

    def gift(self, path, query):
        param = "mwb_wgm_template" if CASE == "old" else "wps_wgm_template"
        marker = "#mwb_gw_email" if CASE == "old" else "#wps_gw_email"
        fragment = f"<style>\n\t{marker} {{ width: 630px !important; }}\n</style>"
        if CASE == "catchall":
            return self._send(200, fragment)
        if path == "/" and param in query and VULN and CASE not in ("version", "other"):
            return self._send(200, fragment)
        if path == f"/wp-content/plugins/{GIFT}/readme.txt":
            title = "Another Plugin" if CASE == "other" else "Ultimate Gift Cards for WooCommerce - Create, Redeem"
            return self._send(200, readme(title, "2.6.6" if VULN else "2.6.7"), "text/plain")
        if path == "/":
            return self._send(200, page())
        self._send(404, "Not found", "text/plain")

    def graphene(self, path, query):
        theme = "Another" if CASE == "other" else "Graphene"
        route = query.get("rest_route", [""])[0]
        if path == "/wp-content/themes/graphene/style.css":
            return self._send(200, f"/*\nTheme Name: \t{theme}\nVersion: \t\t{'2.9.2' if VULN else '2.9.3'}\n*/\n", "text/css")
        if route == "/wp/v2/posts":
            protected = "false" if CASE == "version" else "true"
            return self._send(200, '[{"link":"http:\\/\\/wp.example\\/hello\\/","excerpt":{"rendered":"Hi \\ud83c\\udf89","protected":false}},'
                              '{"link":"http:\\/\\/wp.example\\/secret\\/","excerpt":{"rendered":"","protected":%s}}]' % protected,
                              "application/json")
        if route == "/wp/v2/pages":
            return self._send(200, "[]", "application/json")
        if path == "/secret/":
            og = ('<meta property="og:description" content="Hidden words" />\n'
                  '<meta property="og:updated_time" content="2024-01-01T00:00:00+00:00" />') if VULN else ""
            return self._send(200, page(og, '<form class="post-password-form" method="post"></form>'))
        if path == "/":
            return self._send(200, page('<link href="/wp-content/themes/graphene/style.css?ver=2.9">'))
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
