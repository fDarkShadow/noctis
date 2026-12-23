#!/usr/bin/env python3
"""Mock for the CVE-2026-9691 / 39490 / 22343 / 24611 / 27395 tests.

LOT350_PRODUCT picks the product, LOT350_MODE (vuln|patched) its release,
LOT350_VARIANT: "other" (another product), "asset" (only the home page shows the
version), "libs" (only bundled library assets), "worker" (only sw.js shows the
version), "no_readme" (readme blocked), "no_page" (no published Elementor page), "catchall" (every popup
request answers success without the page).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT350_PRODUCT", "")
VULN = os.environ.get("LOT350_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT350_VARIANT", "")

VERSIONS = {
    "cf7ac": ("1.1.1", "1.1.2"),
    "jupiterx": ("4.11.0", "4.14.2"),
    "dating": ("11.2.0", "11.3.0"),
    "metform": ("3.9.1", "3.9.9"),
    "supportboard": ("3.8.8", "3.8.9"),
}
READMES = {
    "cf7ac": ("cf7-active-campaign", "Integration for ActiveCampaign and Contact Form 7, WPForms, Elementor, Ninja Forms"),
    "jupiterx": ("jupiterx-core", "Jupiter X Core"),
    "metform": ("metform-pro", "MetForm Pro"),
}
PAGE_ID = "5"
SB = "/wp-content/plugins/supportboard/supportboard"


def version():
    old, new = VERSIONS.get(PRODUCT, ("1.0.0", "1.0.0"))
    return old if VULN else new


def home():
    v = version()
    assets = ""
    if PRODUCT == "metform":
        base = "/wp-content/plugins/metform-pro/public/assets"
        if VARIANT == "libs":
            assets = f'<script src="{base}/lib/flatpickr.min.js?ver=3.1.0"></script><script src="{base}/js/swiper.min.js?ver=3.4.2"></script><script src="{base}/js/jquery.magnific-popup.min.js?ver=3.0.0"></script><script src="{base}/js/intlTelInput.min.js?ver=3.4"></script>'
        elif VARIANT == "asset":
            assets = f'<script src="{base}/lib/swiper.min.js?ver=3.4.2"></script><script src="{base}/js/mf-pro.js?ver={v}"></script>'
    if PRODUCT == "supportboard" and VARIANT not in ("worker", "other"):
        assets = f'<script id="sbinit-js" src="{SB}/js/main.js?ver={v}"></script>'
    if PRODUCT == "supportboard" and VARIANT == "other":
        assets = f'<script src="/wp-content/plugins/other/js/main.js?ver=3.0.0"></script>'
    if PRODUCT == "jupiterx" and VARIANT == "no_readme":
        assets = '<link href="/wp-content/plugins/jupiterx-core/assets/x.css?ver=4.11.0">'
    cls = ' class="page page-id-%s elementor-page"' % PAGE_ID if PRODUCT == "jupiterx" and VARIANT != "no_page" else ""
    return f"<html><head>{assets}</head><body{cls}>Home</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if PRODUCT in READMES:
            slug, title = READMES[PRODUCT]
            if url.path == f"/wp-content/plugins/{slug}/readme.txt" and VARIANT not in ("asset", "libs", "no_readme"):
                if VARIANT == "other":
                    title = "Some Other Plugin"
                return self._send(200, f"=== {title} ===\nStable tag: {version()}\n\n== Changelog ==\n\n= {version()} =\n* x\n", "text/plain")
        if PRODUCT == "dating" and url.path == "/wp-content/themes/DA10/style.css":
            name = "Some Other Theme" if VARIANT == "other" else "[PREMIUMPRESS] Dating Theme"
            return self._send(200, f"/*\nTheme Name: {name}\nAuthor: PremiumPress\nVersion: {version()}\n*/\n", "text/css")
        if PRODUCT == "supportboard" and VARIANT == "worker" and url.path == f"{SB}/sw.js":
            return self._send(200, f"var SB_CACHE_NAME = 'sb-{version()}';\n", "application/javascript")
        if url.path != "/":
            return self._send(404, "Not found")
        if parse_qs(url.query).get("rest_route") == ["/wp/v2/pages"]:
            ids = [] if VARIANT == "no_page" else [{"id": int(PAGE_ID)}]
            return self._send(200, json.dumps(ids, separators=(",", ":")), "application/json")
        return self._send(200, home())

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        form = parse_qs(body)
        if PRODUCT == "jupiterx" and urlsplit(self.path).path == "/wp-admin/admin-ajax.php" \
                and form.get("action") == ["jupiterx_popup_get_content"]:
            pid = form.get("data[popup_id]", [""])[0]
            if VARIANT == "catchall":
                return self._send(200, '{"type":"success","content":"<div>hello</div>"}', "application/json")
            if VULN and pid == PAGE_ID and VARIANT != "no_page":
                content = f'<div data-elementor-type="wp-page" data-elementor-id="{pid}" class="elementor">x</div>'
                return self._send(200, json.dumps({"type": "success", "content": content, "data": {"popup_id": pid}}, separators=(",", ":")), "application/json")
            return self._send(200, '{"type":"error","message":"Server error. Please, try again later."}', "application/json")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
