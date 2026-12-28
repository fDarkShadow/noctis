#!/usr/bin/env python3
# Mock of the WordPress products of CVE-2025-31067 (Seven Stars theme), -31072 (Ofiz theme), -31078 (Small Package
# Quotes WWE), -31080 (HTML Forms) and -31081 (Enable Media Replace). MOCK_PRODUCT picks one. Plugin readme lines
# are those of the official packages; the two themes are commercial, so their style.css and fixed versions are
# invented. The AJAX replies are those seen on a local WordPress with the official 5.2.18 and 5.2.19 packages.
# MOCK_MODE: vuln or patched. MOCK_VARIANT: other (another product), noajax (AJAX blocked) or reflector (POST
# bodies echoed back: only the readme version may report). MOCK_PREFIX: WordPress in a sub-directory.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "forms")
MODE = os.environ.get("MOCK_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")


def style(name, version):
    return f"/*\nTheme Name: {name}\nVersion: {version}\n*/\n"


def readme(title, tag, heading, *versions):
    log = "".join(f"{heading.format(v)}\n* Changes\n\n" for v in versions)
    return f"=== {title} ===\nStable tag: {tag}\n\n== Changelog ==\n\n{log}"


WWE = "Small Package Quotes - Worldwide Express Edition"
FORMS = "HTML Forms - Simple WordPress Forms Plugin"
# key: (file, vuln content, patched content)
PRODUCTS = {
    "sevenstars": ("themes/sevenstars/style.css", style("Seven Stars", "1.4.4"), style("Seven Stars", "1.4.5")),
    "ofiz": ("themes/ofiz/style.css", style("Ofiz", "2.0"), style("Ofiz", "2.1")),
    "wwe": ("plugins/small-package-quotes-wwe-edition/readme.txt",
            readme(WWE, "5.2.18", "= {} =", "5.2.18", "5.2.17"), readme(WWE, "5.2.19", "= {} =", "5.2.19", "5.2.18")),
    "forms": ("plugins/html-forms/readme.txt",
              readme(FORMS, "1.5.1", "#### {}", "1.5.1", "1.5.0"),
              readme(FORMS, "1.5.2", "#### {}", "1.5.2", "1.5.1")),
    "emr": ("plugins/enable-media-replace/readme.txt",
            readme("Enable Media Replace", "4.1.5", "= {} =", "4.1.5", "4.1.4"),
            readme("Enable Media Replace", "4.1.6", "= {} =", "4.1.6", "4.1.5")),
}
FILE, VULN, FIXED = PRODUCTS[PRODUCT]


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
        path = urlsplit(self.path).path
        if path != f"{PREFIX}/wp-content/{FILE}":
            return self._send(404, "Not found")
        if VARIANT == "other":
            text = style("Some Other Theme", "1.0") if FILE.endswith(".css") else readme(
                "Some Other Product", "0.1", "= {} =", "0.1")
        else:
            text = VULN if MODE == "vuln" else FIXED
        self._send(200, text, "text/plain; charset=utf-8")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if VARIANT == "reflector":
            return self._send(200, f"<html><body>{unquote(body)}</body></html>")
        form = parse_qs(body)
        action = form.get("action", [""])[0]
        if (self.path != f"{PREFIX}/wp-admin/admin-ajax.php" or PRODUCT != "wwe" or VARIANT
                or action != "en_wwe_small_update_shipping_rule_status"):
            return self._send(400, "0")
        if MODE == "patched":
            return self._send(200, '{"error":true,"message":"Unauthorized Access"}')
        value = form.get("is_active", [""])[0].replace("/", "\\/")
        self._send(200, f'{{"id":"","is_active":"{value}","update_qry":0}}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
