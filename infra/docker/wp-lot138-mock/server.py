#!/usr/bin/env python3
"""WordPress mock for CVE-2026-32464, -66622, -73181, -73187 and -73339.

LOT_PRODUCT  ttd | depicter | scw | mec | epo
LOT_MODE     vuln
             patched   fixed release (ttd has none: the plugin is absent)
             other     WordPress without the plugin
             catchall  answers every request with the same page, echoing the query
             readme    (scw) vulnerable release with no widget on the page
             stale     (scw) fixed release behind a page that still shows ?ver=1.0; would delay if probed
             wpver     (scw) vulnerable release, assets rewritten with the WordPress version
             corever   (mec, epo) fixed release, plugin assets rewritten with the WordPress version
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "ttd")
MODE = os.environ.get("LOT_MODE", "patched")
NONCE = "0a1b2c3d4e"
VERSIONS = {"depicter": ("4.8.0", "4.8.1"), "scw": ("1.4.2", "1.4.3"), "mec": ("7.34.0", "7.35.0"), "epo": ("7.5.3", "7.6")}


def version():
    old, new = VERSIONS.get(PRODUCT, ("", ""))
    return new if MODE in ("patched", "corever", "stale") else old


def page(query):
    head = ('<meta name="generator" content="WordPress 6.9.1" />'
            '<link href="/wp-includes/css/dist/block-library/style.min.css?ver=6.9.1">')
    theme = "twentytwentyfive"
    body = ""
    if PRODUCT == "ttd" and MODE == "vuln":
        chosen = dict(parse_qsl(query)).get("theme", "")
        if chosen == "../themes/twentytwentyfive":
            theme = chosen
    if MODE != "other":
        if PRODUCT == "scw" and MODE in ("vuln", "patched", "stale", "wpver"):
            ver = {"stale": "1.0", "wpver": "6.9.1"}.get(MODE, version())
            head += f'<link href="/wp-content/plugins/sticky-chat-widget/dist/front/css/front.css?ver={ver}">'
            body = f'<script>var gsb_settings = {{"buttons":[],"form_data_nonce":"{NONCE}"}};</script>'
        if PRODUCT == "mec":
            ver = "6.9.1" if MODE == "corever" else version()
            head += f'<script src="/wp-content/plugins/modern-events-calendar/assets/js/frontend.js?ver={ver}"></script>'
        if PRODUCT == "epo":
            body = '<a class="woocommerce" href="http://shop.example/product/mug/">Mug</a>'
    return f'<html><head>{head}<link href="/wp-content/themes/{theme}/style.css?ver=1.3"></head><body>{body}</body></html>'


def product_page():
    ver = "6.9.1" if MODE == "corever" else version()
    if MODE == "other":
        return "<html><body>a mug</body></html>"
    return (page("") + '<script src="/wp-content/plugins/woocommerce-tm-extra-product-options/assets/js/epo.min.js'
            f'?ver={ver}"></script>')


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
        if MODE == "catchall":
            self._send(200, page("") + f"<p>{self.path}</p>")
            return
        readmes = {"depicter": ("depicter", "Popup and Slider Builder by Depicter - Add Email collecting Popup"),
                   "scw": ("sticky-chat-widget", "Sticky Chat Widget")}
        if url.path == "/":
            self._send(200, page(url.query))
        elif PRODUCT in readmes and MODE != "other" and url.path == f"/wp-content/plugins/{readmes[PRODUCT][0]}/readme.txt":
            self._send(200, f"=== {readmes[PRODUCT][1]} ===\nStable tag: {version()}\n", "text/plain; charset=utf-8")
        elif PRODUCT == "epo" and url.path == "/product/mug/":
            self._send(200, product_page())
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qsl(self.rfile.read(length).decode(errors="replace"), keep_blank_values=True)
        fields = dict(form)
        if not (PRODUCT == "scw" and MODE != "other" and urlsplit(self.path).path == "/wp-admin/admin-ajax.php"
                and fields.get("action") == "scw_save_form_data"):
            self._send(400, "0")
            return
        stored = True
        if MODE in ("vuln", "readme", "stale", "wpver") and fields.get("nonce") == NONCE:
            for key, _ in form:
                delay = re.search(r"page_url`\) SELECT 0,0 FROM DUAL WHERE SLEEP\((\d)\) -- ", key)
                if delay:
                    time.sleep(int(delay.group(1)))
                    stored = False
        status = 1 if stored else 0
        self._send(200, f'{{"status":{status},"message":null,"data":{{"URL":""}},"has_error":[],"has_error_valid":[]}}',
                   "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
