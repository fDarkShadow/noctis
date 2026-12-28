#!/usr/bin/env python3
"""Mock of five WordPress plugins (PRODUCT): altcoin, zalo, cf7, cookies, random, other.

ACG_MODE=vuln serves a release affected by the flaw, patched a release that is not (or, for Cookies Pro,
a site without the plugin). PREFIX installs WordPress in a subdirectory. VIEW=readme hides every
public-page trace and leaves only the plugin readme (for altcoin: no request token on the home page).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("ACG_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "other")
PREFIX = os.environ.get("PREFIX", "")
VIEW = os.environ.get("VIEW", "")
TOKEN = "a815f6ce70"


def home():
    if VIEW == "readme" and PRODUCT != "altcoin":
        return "<html><body>Welcome</body></html>"
    head = '<link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css?ver=6.6.2">'
    foot = ""
    if PRODUCT == "altcoin" and VIEW != "readme":
        head += ('<script id="wapg-ajax-js-extra">var wapg_ajax = {"ajax_url":"/wp-admin/admin-ajax.php",'
                 '"cs_token":"%s","action":"_cs_wapg_custom_call"};</script>' % TOKEN)
    if PRODUCT == "cf7":
        head += ('<script src="%s/wp-content/plugins/cf7-utm-tracking/assets/traffic_source2.min.js?ver=%s"></script>'
                 % (PREFIX, "1.4" if VULN else "2.2"))
    if PRODUCT == "cookies" and VULN:
        head += '<script src="%s/wp-content/plugins/cookies-pro/js/Cookies_Pro.js?ver=6.6.2"></script>' % PREFIX
        foot = '<div class="coockie_banner" style="position: fixed;"><p>Cookies</p></div>'
    return "<!DOCTYPE html><html><head>%s</head><body>Welcome%s</body></html>" % (head, foot)


READMES = {
    "altcoin": ("woo-altcoin-payment-gateway/readme.txt",
                "=== Bitcoin / AltCoin Payment Gateway for WooCommerce & Multivendor store / shop ===\n"
                "Stable tag: %s\n" % ("1.7.6" if VULN else "1.7.7")),
    "zalo": ("zalo-live-chat/README.txt",
             "=== Plugin Name ===\nTags: zalo live chat\nStable tag: 4.3\n\nZalo Official Account\n\n"
             "== Changelog ==\n\n= 1.0 =\n* first version\n= 1.1 =\n* help text\n"
             + ("" if VULN else "= 1.2 =\n* security fix\n")),
    "cf7": ("cf7-utm-tracking/readme.txt",
            '=== UTM tags + Landing page + "gclid" tracking for Contact Form 7 ===\n\n== Changelog ==\n\n'
            + ("" if VULN else "/* VER 2.2 - 01/03/2025 */\n")
            + "/* VER 1.4 - 17/08/2019 */\n/* VER 1.3 - 07/06/2019 */\n"),
    "cookies": ("cookies-pro/readme.txt",
                "=== Cookies Pro ===\nContributors: pixelprocursos\nDonate link: http://www.pixelpro.es\n"
                "Stable tag: 4.3\n"),
    "random": ("random-image-selector/readme.txt",
               "=== Random Image Selector ===\nStable Tag: %s\n" % ("1.5.6" if VULN else "2.5")),
    "other": ("zalo-live-chat/README.txt", "=== Another Chat ===\nStable tag: 1.0\n\n= 1.0 =\n"),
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

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if path == "/":
            return self._send(200, home())
        name, text = READMES.get(PRODUCT, READMES["other"])
        if PRODUCT == "other" and path in ["/wp-content/plugins/" + n for n, _ in READMES.values()]:
            return self._send(200, text, "text/plain")
        if path == "/wp-content/plugins/" + name and not (PRODUCT == "cookies" and not VULN):
            return self._send(200, text, "text/plain")
        if path == "/wp-admin/admin-ajax.php" and PRODUCT == "altcoin":
            q = parse_qs(url.query)
            if q.get("data[method]") != ["admin\\builders\\CsAdminPageBuilder@generate_page"]:
                return self._send(200, "")
            if q.get("cs_token") != [TOKEN]:
                return self._send(200, '{"status":false,"title":"Invalid token"}', "application/json")
            title = q.get("data[title]", ["---"])[0]
            if not VULN:
                title = html.escape(title)
            return self._send(200, '<div class="wrap"><div class="panel-heading">\n'
                                   '            <h3 class="title"> %s</h3></div></div>' % title)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
