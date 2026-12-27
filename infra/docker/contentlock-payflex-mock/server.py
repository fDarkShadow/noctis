#!/usr/bin/env python3
"""WordPress content-restriction and payment plugins: one mode per scenario (WPCR_MODE=<kind>-<plugin>)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

KIND, _, PLUGIN = os.environ.get("WPCR_MODE", "patched-cc").partition("-")

README = {
    "cc": ("content-control", "readme.txt", "=== Content Control - The Ultimate Content Restriction Plugin ===", "2.1.0", "2.2.0"),
    "pa": ("content-protector", "readme.txt", "=== Passster - Password Protect Pages and Content ===", "4.2.6.2", "4.2.6.6"),
    "pp": ("password-protect-page", "README.txt", "=== PPWP - Password Protect Pages ===", "1.8.9", "1.9.0"),
    "pf": ("payflex-payment-gateway", "readme.txt", "=== Payflex Payment Gateway ===", "2.5.0", "2.6.0"),
    "cd": ("woo-product-category-discount", "readme.txt", "=== Simple Discount Rules for Woocommerce ===", None, None),
}
POSTS = '[{"id":4,"link":"%s://%s/secret/","content":{"rendered":"<p>Members only.</p>\\n","protected":false}}]'
FORM = '<html><body class="ppwp-sitewide-protection"><form class="ppw-swp-form" method="post"><input type="password" name="input_wp_protect_password"></form></body></html>'
GATE = '<html><body><div class="passster-form" id="ps-874"><form></form></div></body></html>'


def readme():
    _, _, title, old, new = README[PLUGIN]
    fixed = KIND == "patched"
    if PLUGIN == "cd":
        log = "= 4.11 =\n* Nonce\n\n= 4.12 =\n* Capability check\n"
        if fixed:
            log += "\n= 4.13 =\n* Capability check for AJAX\n"
        return "%s\nStable tag: trunk\n\n== Changelog ==\n\n%s" % (title, log)
    return "%s\nStable tag: %s\n" % (title, new if fixed else old)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=utf-8", location=None):
        body = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _base(self):
        scheme = "https" if hasattr(self.connection, "cipher") else "http"
        return "%s://%s" % (scheme, self.headers.get("Host", "localhost"))

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        route = query.get("rest_route", [""])[0] or url.path.replace("/wp-json", "", 1)
        if KIND == "partial" and url.path == "/":
            return self._send(302, location=self._base() + "/gate/")
        if KIND == "partial" and url.path == "/gate/":
            return self._send(200, GATE)
        if KIND == "other":
            return self._send(200, "<html><body>Another site</body></html>")
        if KIND == "catchall":
            return self._send(302, location=self._base() + "/checkout/order-received/&status=confirmed")
        if url.path == "/wp-content/plugins/%s/%s" % README[PLUGIN][:2]:
            return self._send(200, readme(), "text/plain")
        if "wc-api" in query:
            return self._callback(query["wc-api"][0].lower())
        if route.startswith("/wp/v2/"):
            return self._rest(route)
        if url.path == "/secret/" and PLUGIN == "cc" and KIND in ("vuln", "patched", "inactive"):
            return self._send(302, location=self._base() + "/wp-login.php?redirect_to=%2Fsecret%2F")
        if PLUGIN == "pa" and KIND in ("vuln", "patched"):
            if url.path == "/gate/":
                return self._send(200, GATE)
            if url.path == "/":
                return self._send(302, location=self._base() + "/gate/")
        if PLUGIN == "pa" and KIND in ("vuln", "patched"):
            return self._send(302, location=self._base() + "/gate/")
        if route == "/" and PLUGIN == "cc" and KIND != "inactive":
            return self._send(200, '{"namespaces":["wp\\/v2","content-control\\/v2"]}', "application/json")
        if url.path == "/":
            if PLUGIN == "pp" and KIND in ("vuln", "patched"):
                return self._send(200, FORM)
            return self._send(200, "<html><body>Blog</body></html>")
        return self._send(404, "Not found")

    def _rest(self, route):
        if KIND == "patched" and PLUGIN == "pa":
            return self._send(401, '{"code":"rest_not_logged_in","data":{"status":401}}', "application/json")
        if KIND == "patched" and PLUGIN == "pp":
            return self._send(404, '{"code":"rest_no_route","data":{"status":404}}', "application/json")
        if route == "/wp/v2/posts":
            host = self.headers.get("Host", "localhost")
            scheme = self._base().split(":")[0]
            body = POSTS % (scheme, host)
            if KIND == "patched":
                body = body.replace("<p>Members only.</p>\\n", "")
            return self._send(200, body, "application/json")
        return self._send(200, "[]", "application/json")

    def _callback(self, name):
        confirmed = self._base() + "/checkout/order-received/&status=confirmed"
        if KIND == "blocked":
            return self._send(403, "Forbidden")
        if KIND == "redirected":
            return self._send(302, location=self._base() + "/en/")
        if PLUGIN != "pf" or name != "wc_gateway_partpay" or KIND == "inactive":
            return self._send(400, "-1")
        if KIND == "patched":
            return self._send(302, location=self._base() + "/checkout/order-received/")
        return self._send(302, location=confirmed)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
