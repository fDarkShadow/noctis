#!/usr/bin/env python3
"""Mock for lot 5195: WordPress plugin readme files, the AA Cash Calculator page (CVE-2024-0848) and the
GlassFish Administration Console (CVE-2024-10029). LOT5195_PRODUCT selects the product, LOT5195_MODE is vuln
or patched, LOT5195_VARIANT: "" | other | catchall, LOT5195_PREFIX a WordPress sub-directory."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT5195_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT5195_PRODUCT", "")
PREFIX = os.environ.get("LOT5195_PREFIX", "")
VARIANT = os.environ.get("LOT5195_VARIANT", "")

# readme title, affected release, release outside the range
PLUGINS = {
    "aa-calculator": ("AA Cash Calculator", "1.0", "1.0.1"),
    "wp-event-manager": ("WP Event Manager \u2013 Events Calendar, Registrations", "3.1.42", "3.1.43"),
    "dashboard-widgets-suite": ("Dashboard Widgets Suite", "3.4.3", "3.4.4"),
    "persian-woocommerce-sms": ("Persian WooCommerce SMS", "7.0.5", "7.0.6"),
}

LOGIN = ('<title>Login</title><img src="/resource/community-theme/images/login-product_name_open.png">'
         '<form action="j_security_check" method="POST"><input name="j_username" id="Login.username"></form>')
# another Java application with its own FORM login on a server that says GlassFish
OTHER_LOGIN = '<title>Sign in</title><form action="j_security_check" method="POST"><input name="j_username"></form>'


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        if PRODUCT == "glassfish" and VARIANT != "other":
            return "Eclipse GlassFish " + ("8.0.5" if VULN else "8.0.6")
        return "Apache"

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _glassfish(self, url):
        if url.path == "/j_security_check" and self.command == "POST":
            form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
            if (form.get("j_username") == ["admin"] and form.get("j_password") == ["s3cret+pass&1"]
                    and "JSESSIONID=anon" in (self.headers.get("Cookie") or "")):
                return self._send(302, "", extra={"Set-Cookie": "JSESSIONID=auth; Path=/; HttpOnly",
                                                  "Location": "/shared/instanceStatus.jsf"})
            return self._send(200, "<title>Login Error</title>")
        if url.path == "/shared/instanceStatus.jsf":
            if "JSESSIONID=auth" not in (self.headers.get("Cookie") or ""):
                return self._send(200, LOGIN if VARIANT != "otherlogin" else OTHER_LOGIN,
                                  extra={"Set-Cookie": "JSESSIONID=anon; Path=/; HttpOnly"})
            name = parse_qs(url.query).get("instanceName", [""])[0]
            # both escape angle brackets; the affected page leaves the quote alone
            value = name.replace("<", "&lt;").replace(">", "&gt;") if VULN else html.escape(name)
            return self._send(200, f'<span class="instance-name" data-instancename="{value}"/>')
        if url.path == "/":
            return self._send(200, "<title>GlassFish Server - Server Running</title>")
        return self._send(404, "Not found")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        if PRODUCT == "glassfish":
            if VARIANT == "other":
                return self._send(200, "<h1>Example Server 8.0.5</h1>")
            return self._glassfish(url)
        title, bad, fixed = PLUGINS.get(PRODUCT, ("", "", ""))
        version = bad if VULN else fixed
        if title and url.path == f"{PREFIX}/wp-content/plugins/{PRODUCT}/readme.txt":
            if VARIANT == "other":
                title = "Another Plugin"
            return self._send(200, f"=== {title} ===\nContributors: mock\nStable tag: {version}\n", "text/plain")
        if PRODUCT == "aa-calculator" and VARIANT != "noshortcode":
            if query.get("rest_route") == ["/wp/v2/pages"] and query.get("search") == ["view_calculator"]:
                return self._send(200, '[{"link":"http:\\/\\/wp.example\\/quote-tool\\/"}]', "application/json")
            if url.path == f"/quote-tool/":
                invoice = query.get("invoice", [None])[0]
                if invoice is None:
                    return self._send(200, '<div class="calculator"><form id="aa_calculate"></form></div>')
                if not VULN:
                    invoice = html.escape(invoice)
                return self._send(200, f'<div class="calculator-input-element"><p>Invoice Total :</p></div>'
                                       f'<div class="calculator-input-value">{invoice}</div>')
        return self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
