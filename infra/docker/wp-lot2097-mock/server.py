#!/usr/bin/env python3
"""Mock of a WordPress site with four plugins (CVE-2025-9485, -9697, -9762, -9967).

LOT2097_MODE: vuln, patched (fixed releases), other (a site without these plugins),
readme (vulnerable releases, nothing to probe: no provider button, no product, no script),
echo (a catch-all that reflects the request)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT2097_MODE", "patched")
VULN = MODE in ("vuln", "readme")


def readme(title, stable, changelog=""):
    text = "=== %s ===\nContributors: x\nStable tag: %s\n\n== Description ==\nLab.\n" % (title, stable)
    if changelog:
        text += "\n== Changelog ==\n\n= %s =\n* Entry.\n" % changelog
    return text


READMES = {
    "miniorange-login-with-eve-online-google-facebook": readme(
        "OAuth Single Sign On - SSO (OAuth Client)", "6.26.12" if VULN else "6.26.13"),
    "ajax-woosearch": readme("Ajax WooSearch", "trunk", "1.0.0" if VULN else "1.1.0"),
    "post-by-email": readme("Post By Email", "trunk", "1.0.4b" if VULN else "1.0.5"),
    "orion-sms-otp-verification": readme("Orion SMS OTP Verification.", "4.9.2" if VULN else "2.0.0"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % self.path)
        if MODE == "other":
            return self._send(404, "Not found")
        for slug, text in READMES.items():
            if url.path == "/wp-content/plugins/%s/readme.txt" % slug:
                return self._send(200, text, "text/plain")
        if "id_token" in query and "code" in query:
            if MODE == "vuln":
                return self._send(200, "Invalid response received.<br><b>Id_token : </b>%s" % query["id_token"][0])
            return self._send(500, "<p>Authentication failed. Please try again.</p>")
        if url.path == "/wp-login.php":
            button = "" if MODE == "readme" else (
                "<a href=\"javascript:void(0)\" onClick=\"moOAuthLoginNew('corpsso');\">Login with Corpsso</a>")
            return self._send(200, "<html><body><form id=\"loginform\">%s</form></body></html>" % button)
        if url.path == "/":
            base = "/wp-content/plugins/orion-sms-otp-verification/vendor/js/"
            scripts = "<script src=\"%smain.js?ver=1.0\"></script>" % base
            if MODE == "vuln":
                scripts += "<script id=\"ihs_otp_reset_password_js-js\" src=\"%sreset-password.js?ver=1.0\"></script>" % base
            return self._send(200, "<html><body>WordPress%s</body></html>" % scripts)
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if MODE == "echo":
            return self._send(200, "<html><body><a class=\"woos-product-link\">x</a></body></html>")
        if MODE == "other" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if form.get("action", [""])[0] != "woos_search_product_action":
            return self._send(400, "0")
        # The fixed behaviour casts the category to a number, so neither condition matches.
        if MODE == "vuln" and form.get("category", [""])[0] == "-1 OR 1=1":
            return self._send(200, "<li><a class=\"woos-product-link\" href=\"/product/a/\">A</a></li>")
        return self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
