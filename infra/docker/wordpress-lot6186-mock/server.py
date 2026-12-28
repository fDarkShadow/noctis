#!/usr/bin/env python3
# Mock of the WordPress plugins of CVE-2025-32611 (TBC payment gateway), -32615 (Clinked Client Portal),
# -32622 (OTP-less one tap Sign in) and -32625 (Mobile Blocks). MOCK_PRODUCT picks one. Readme titles and Stable
# tags are those of the official packages; where no fixed release exists the patched readme is an invented next
# release. The TBC redirect form, the Clinked login form and its REST page are shaped on the official packages run
# on a real WordPress (magic quotes add a backslash before a posted quote).
# MOCK_MODE: vuln, vuln_page (Clinked: form on another page), vuln_noform (readme only),
# vuln_noreadme (TBC: readme blocked), patched, other (another
# product) or reflector (every request is echoed raw).
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "tbc")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
PLUGINS = "/wp-content/plugins/"


def readme(title, tag, extra=""):
    return f"=== {title} ===\n{extra}Stable tag: {tag}\n\n== Changelog ==\n\n= {tag} =\n* Changes\n"


# key: (slug, vulnerable readme, fixed readme)
PRODUCTS = {
    "tbc": ("woo-tbc-payment-gateway",
            readme("WooCommerce TBC Credit Card Payment Gateway (Free)", "2.0.0"),
            readme("WooCommerce TBC Credit Card Payment Gateway (Free)", "2.0.1")),
    "clinked": ("clinked-client-portal", readme("Clinked Client Portal", "1.10"), readme("Clinked Client Portal", "1.11")),
    "otpless": ("otpless", readme("OTP-less one tap Sign in", "2.0.58"), readme("OTP-less one tap Sign in", "2.0.59")),
    "mobile": ("mobile-pages", readme("Mobile Blocks", "1.0.2", "Contributors: pootlepress, shramee, jamie\n"),
               readme("Mobile Blocks", "1.0.3", "Contributors: pootlepress, shramee, jamie\n")),
}
SLUG, VULN, FIXED = PRODUCTS[PRODUCT]


def esc(value):
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def redirect_form(value):
    """redirect_to_payment_form() of the TBC plugin."""
    value = esc(value) if MODE == "patched" else value.replace('"', '\\"')
    return ('<html><head><title>TBC</title></head><body>\n'
            '<form name="returnform" action="https://noctis.ufc.ge/ecomm2/ClientHandler" method="POST">\n'
            f'<input type="hidden" name="trans_id" value="{value}">\n</form></body></html>')


def login_form(username):
    """[clinked-login] shortcode of the Clinked plugin."""
    value = esc(username) if MODE == "patched" else username.replace('"', '\\"')
    return ('<div class="clinked-container"><form method="post" class="clinked-login">\n'
            f'<input id="clinked-login-form-username" type="text" name="username" value="{value}">\n</form></div>')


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

    def _page(self, posted):
        url = urlsplit(self.path)
        if MODE == "reflector":
            return self._send(200, f"<html><body>{unquote(self.path)} {unquote(posted)}</body></html>")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = parse_qs(url.query)
        if MODE == "other":
            return self._send(200 if path == "/" else 404, "<html><body>Another site</body></html>")
        if path == PLUGINS + SLUG + "/readme.txt" and MODE != "vuln_noreadme":
            return self._send(200, FIXED if MODE == "patched" else VULN, "text/plain")
        if PRODUCT == "tbc" and path == "/" and query.get("wc-api") == ["redirect_to_payment_form"] and MODE != "vuln_noform":
            return self._send(200, redirect_form(query.get("transaction_id", [""])[0]))
        if PRODUCT == "clinked" and MODE != "vuln_noform":
            form_at_home = MODE != "vuln_page"
            username = parse_qs(posted).get("username", [""])[0]
            if query.get("rest_route") == ["/wp/v2/pages"]:
                pages = [] if form_at_home else [{"link": "http://wordpress.invalid" + PREFIX + "/?page_id=10",
                                                  "content": {"rendered": login_form("")}}]
                return self._send(200, json.dumps(pages), "application/json")
            if path == "/" and query.get("page_id") == ["10"]:
                return self._send(200, f"<html><body>{login_form(username)}</body></html>")
            if path == "/" and not query and form_at_home:
                return self._send(200, f"<html><body>{login_form(username)}</body></html>")
        if path == "/":
            return self._send(200, "<html><body>Just another WordPress site</body></html>")
        return self._send(404, "Not found")

    def do_GET(self):
        self._page("")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._page(self.rfile.read(length).decode("utf-8", "replace"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
