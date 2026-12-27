#!/usr/bin/env python3
# Mock of the WordPress plugins of CVE-2024-32547 (Code Insert Manager), -32587 (EnvialoSimple), -37515 (XPlainer),
# -37943 (YITH Ajax Product Filter) and -43274 (JS Help Desk). MOCK_PRODUCT picks one.
# MOCK_MODE: vuln, patched, other (another product's readme under the same path).
# Code Insert Manager has no fixed release: its "patched" version is made up.
# JS Help Desk also serves the REST page search and the control panel page; before 2.8.7 it prints the
# administration theme form to an anonymous visitor who adds jstmod=themes&jstlay=admin_themes.
# MOCK_NOPAGE=1 hides the control panel page. MOCK_CATCHALL=1 prints the form on every page.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "ci")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
NOPAGE = os.environ.get("MOCK_NOPAGE") == "1"
CATCHALL = os.environ.get("MOCK_CATCHALL") == "1"

PRODUCTS = {
    # key: (slug, readme title, last affected version, later version)
    "ci": ("q2w3-inc-manager", "Code Insert Manager (Q2W3 Inc Manager)", "2.5.3", "2.5.4"),
    "es": ("envialosimple-email-marketing-y-newsletters-gratis", "EnvíaloSimple: Email Marketing y Newsletters", "2.2", "2.3"),
    "xp": ("faq-for-woocommerce", "XPlainer - WooCommerce Product FAQ [WooCommerce Accordion FAQ Plugin]", "1.6.3", "1.6.4"),
    "yi": ("yith-woocommerce-ajax-navigation", "YITH WooCommerce Ajax Product Filter", "5.1.0", "5.2.0"),
    "js": ("js-support-ticket", "JS Help Desk - The Ultimate Help Desk & Support Plugin", "2.8.6", "2.8.7"),
}
SLUG, TITLE, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
VERSION = VULN_VERSION if MODE == "vuln" else FIXED_VERSION
README = f"{PREFIX}/wp-content/plugins/{SLUG}/readme.txt"

PAGE = """<html><head><link rel="stylesheet" href="{p}/wp-content/plugins/js-support-ticket/includes/css/style.css?ver=6.6.2" /></head>
<body><div class="js-ticket-wrapper">Control Panel</div>{extra}</body></html>"""
FORM = """<div id="jsstadmin-wrapper"><form action="http://wp.example{p}/wp-admin/admin.php?page=themes&#038;task=savetheme&#038;_wpnonce=0123456789" method="POST" name="adminForm" id="adminForm">
<input type="text" name="color1" id="color1" value="" style="background:;"/>
<input type="text" name="color7" id="color7" value="" style="background:;"/>
<input type="hidden" name="form_request" value="jssupportticket" /></form></div>"""


def readme():
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 0.1\n\n== Changelog ==\n\n= 0.1 =\n* First release\n"
    return f"\ufeff=== {TITLE} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Changes\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        path, q = unquote(url.path), parse_qs(url.query)
        ctype = "text/plain; charset=utf-8"
        code, body = 404, "Not found"
        if path == README:
            code, body = 200, readme()
        elif PRODUCT == "js" and MODE != "other" and path == PREFIX + "/" and "rest_route" in q:
            found = not NOPAGE and q.get("search") == ["jssupportticket"]
            code, ctype = 200, "application/json"
            body = '[{"id":4,"slug":"js-support-ticket-controlpanel"}]' if found else "[]"
        elif PRODUCT == "js" and MODE != "other" and path == PREFIX + "/" and q.get("page_id") == ["4"] and not NOPAGE:
            admin = q.get("jstmod") == ["themes"] and q.get("jstlay") == ["admin_themes"]
            extra = FORM.format(p=PREFIX) if CATCHALL or (admin and MODE == "vuln") else ""
            code, ctype, body = 200, "text/html; charset=utf-8", PAGE.format(p=PREFIX, extra=extra)
        elif path == "/":
            code, body = 200, "Home"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
