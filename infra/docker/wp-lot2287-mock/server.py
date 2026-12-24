#!/usr/bin/env python3
# WordPress sites carrying one of the plugins of CVE-2025-32654/32656/32663/32668/32672.
# MOCK_PRODUCT selects the plugin. MOCK_MODE: vuln or patched (first version outside the range).
# MOCK_VARIANT: other (another plugin under the same path), blocked (vulnerable release, request filtered),
# upper (README.txt only), paged (pagination markup), assets (no readme, version on the home page assets), libs (home page lists bundled libraries only),
# catchall (every request answers with the OPML document). MOCK_PREFIX: sub-directory install.
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "motors")
MODE = os.environ.get("MOCK_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

SLUG, TITLE, BAD, GOOD = {
    "motors": ("motors-car-dealership-classified-listings", "Motors – Car Dealership & Classified Listings Plugin", "1.4.71", "1.4.72"),
    "ube": ("ultimate-bootstrap-elements-for-elementor", "Ultimate Bootstrap Elements for Elementor", "1.4.9", "1.5.0"),
    "fat": ("fat-coming-soon", "FAT Cooming Soon", "1.1.0", "1.1.1"),
    "rem": ("real-estate-manager", "Properties and Agents - Real Estate Manager", "7.3", "7.4"),
    "tsp": ("testimonial-slider-showcase-pro", "Testimonial Slider and Showcase Pro", "2.3.15", "2.3.16"),
}[PRODUCT]
VERSION = GOOD if MODE == "patched" else BAD
if VARIANT == "other":
    TITLE = "Some Other Product"
EXPLOITABLE = MODE == "vuln" and VARIANT not in ("other", "blocked")
NONCE = "0a1b2c3d4e"
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n\t\t<title>Links</title>\n\t</head>\n\t<body>\n</body>\n</opml>\n'
UP4 = "../../../../wp-links-opml"
UP6 = "../../../../../../wp-links-opml"


def soon(header):
    top = header if header is not None else "<header></header>"
    return f'<!DOCTYPE html><html><body>{top}<div class="lk-coming-soon-container">Soon</div></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, value):
        # PHP's json_encode escapes slashes
        self._send(200, json.dumps(value, separators=(",", ":")).replace("/", "\\/"), "application/json")

    def _url(self, path):
        return f"http://{self.headers.get('Host', 'x')}{PREFIX}{path}"

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if not url.path.startswith(PREFIX):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        readme = "README.txt" if VARIANT == "upper" else "readme.txt"
        if path == f"/wp-content/plugins/{SLUG}/{readme}" and VARIANT not in ("assets", "libs"):
            return self._send(200, f"=== {TITLE} ===\nContributors: x\nStable tag: {VERSION}\n", "text/plain")
        if q.get("rest_route") == ["/wp/v2/pages"]:
            if PRODUCT == "fat":
                return self._json([{"link": self._url("/soon/"), "template": "page-templates/coming-soon-template.php"}])
            return self._json([{"link": self._url("/about/")}, {"link": self._url("/news-list/")}])
        if PRODUCT == "fat" and path == "/soon/":
            header = q.get("header", [None])[0]
            if header is None:
                return self._send(200, soon(None))
            if VARIANT == "catchall" or (EXPLOITABLE and header == UP4):
                return self._send(200, soon(OPML))
            if EXPLOITABLE:
                return self._send(200, soon(""))
            return self._send(200, soon(None))
        if PRODUCT == "ube" and path == "/news-list/":
            attrs = [f'data-nonce="{NONCE}"', 'data-widget="a3"']
            if VARIANT == "paged":  # pagination, next/previous and category filter markup
                attrs.reverse()
            return self._send(200, '<html><body><div class="ube-post-grid"><button class="btn" data-page="1"\n'
                                   f'            {attrs[0]}\n            {attrs[1]}>Load</button></div></body></html>')
        if path == "/":
            if PRODUCT == "motors":
                return self._send(200, '<html><script>var mew_nonces = {"motors_grid_tabs":"1111111111",'
                                       f'"motors_ml_grid_tabs":"{NONCE}"}};</script></html>')
            if PRODUCT == "tsp":
                base = f"{PREFIX}/wp-content/plugins/{SLUG if VARIANT != 'other' else 'some-other-plugin'}"
                libs = f'<link href="{base}/vendor/swiper/swiper.min.css?ver=2.0.1">' \
                       f'<script src="{base}/vendor/isotope/isotope.pkgd.min.js?ver=2.2.0"></script>'
                own = "" if VARIANT == "libs" else f'<link href="{base}/assets/css/wptestimonial.css?ver={VERSION}">'
                return self._send(200, f"<html><head>{libs}{own}</head></html>")
            return self._send(200, "<html><body>Site</body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1"))
        action = form.get("action", [""])[0]
        if urlsplit(self.path).path != f"{PREFIX}/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        catchall = VARIANT == "catchall"
        if PRODUCT == "motors" and action == "ml_grid_tabs":
            if form.get("security", [""])[0] != NONCE:
                return self._send(403, "-1")
            template = form.get("template", [""])[0]
            row = '<div class="row row-1 car-listing-row">%s</div>'
            if catchall or (EXPLOITABLE and template == UP4):
                return self._json({"html": row % OPML})
            if EXPLOITABLE:
                return self._send(500, row % "<p>There has been a critical error on this website.</p>")
            return self._json({"success": False, "data": "Invalid template"})
        if PRODUCT == "ube" and action == "ube_load_more":
            if form.get("nonceField", [""])[0] != NONCE:
                return self._send(200, "0")
            layout = parse_qs(form.get("settings", [""])[0]).get("post_layout", [""])[0]
            content = OPML if catchall or (EXPLOITABLE and layout == UP6) else "\n\t\t\t"
            if not EXPLOITABLE and not catchall:
                content = '<div><article class="card ube-post-item ube-post-grid-layout-01"></article></div>'
            return self._json({"success": True, "data": {"content": content, "widget_id": "noctis"}})
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
