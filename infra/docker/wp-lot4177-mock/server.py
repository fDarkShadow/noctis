#!/usr/bin/env python3
"""WordPress with one of the lot 4177 plugins (CVE-2024-32086/32712/32715/32724/32726).

MOCK_PRODUCT: citadela | podlove | olive | shark | dashboard.
MOCK_VARIANT: assets (no readme, version only on the front page), libs (front page lists only
libraries and WordPress-versioned assets), mixed (as assets, plus an unlisted old library), nogen
(as assets, WordPress version only visible on a core stylesheet), other (plugin absent), catchall (every request succeeds).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
VARIANT = os.environ.get("MOCK_VARIANT", "")
OLIVE = "/olive-one-click-demo-import/v1"

# product: (slug, readme title, vulnerable version, fixed version, front page asset)
PLUGINS = {
    "citadela": ("citadela-directory", "Citadela Directory", "5.18.1", "5.19.1", "plugin/assets/public.css"),
    "podlove": ("podlove-podcasting-plugin-for-wordpress", "Podlove Podcast Publisher", "4.0.14", "4.0.15",
                "css/admin-font.css"),
    "dashboard": ("frontend-dashboard", "Frontend Dashboard", "2.2.2", "2.2.4", "assets/frontend/css/common-style.css"),
}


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

    def _front(self):
        if PRODUCT not in PLUGINS or VARIANT == "other":
            return "<html><head><title>Blog</title></head></html>"
        slug, _, vuln, fixed, asset = PLUGINS[PRODUCT]
        base = "/wp-content/plugins/%s/" % slug
        version = vuln if VULN else fixed
        if VARIANT == "nogen" and PRODUCT == "citadela":
            version = "5.9.0" if VULN else fixed
        head = '<meta name="generator" content="WordPress 5.9.3" />'
        if VARIANT == "mixed":
            # an unlisted library with a low number next to the plugin's own asset
            head += "<script src='%sdesign/js/sticky.min.js?ver=5.0.0'></script>" % base
        if VARIANT == "nogen":
            head = "<link href='/wp-includes/css/dist/block-library/style.min.css?ver=5.8.2' />"
        if VARIANT == "libs":
            head += "<link href='%sassets/swiper/swiper.min.css?ver=4.4.6' />" % base
            head += "<script src='%splugin/public.js?ver=5.9.3'></script>" % base
        else:
            head += "<link href='%sassets/select2/select2.css?ver=4.0.13' />" % base
            head += "<link href='%s%s?ver=%s' />" % (base, asset, version)
        return "<html><head>%s</head><body>Blog</body></html>" % head

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if VARIANT == "catchall":
            return self._send(200, "get_theme_manual_import_demo_styles", "application/json")
        if PRODUCT == "olive" and VARIANT != "other" and url.path == "/" and route == OLIVE:
            return self._send(200, '{"namespace":"olive-one-click-demo-import\\/v1","routes":{"%s":{}}}'
                              % (OLIVE + "/get_theme_manual_import_demo_styles").replace("/", "\\/"),
                              "application/json")
        if PRODUCT in PLUGINS and VARIANT not in ("other", "assets", "libs", "mixed", "nogen"):
            slug, title, vuln, fixed, _ = PLUGINS[PRODUCT]
            if url.path == "/wp-content/plugins/%s/readme.txt" % slug:
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, vuln if VULN else fixed), "text/plain")
        if url.path == "/" and not url.query:
            return self._send(200, self._front())
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if VARIANT == "catchall":
            return self._send(200, "5" if "admin-ajax" in url.path else "", "application/json")
        if PRODUCT == "olive" and VARIANT != "other" and url.path == "/" and route.startswith(OLIVE):
            if route != OLIVE + "/get_theme_manual_import_demo_styles":
                return self._send(404, '{"code":"rest_no_route","data":{"status":404}}', "application/json")
            if VULN:
                return self._send(200, "", "application/json")
            return self._send(401, '{"code":"rest_forbidden","data":{"status":401}}', "application/json")
        if url.path == "/wp-admin/admin-ajax.php":
            action = form.get("action", [""])[0]
            if PRODUCT == "shark" and VARIANT != "other" and VULN and action == "getProductsCount-alibay":
                return self._send(200, "12", "application/json")
            return self._send(400, "0")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
