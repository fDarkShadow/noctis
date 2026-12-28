#!/usr/bin/env python3
# Mock of five WordPress plugins (lot 6078): their readme files and, for two of them, the PHP script
# that prints a query parameter (MOCK_PRODUCT selects one plugin).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

# slug: (readme file, readme of the affected release, readme of a later hypothetical release)
PRODUCTS = {
    "advanced-angular-contact-form": (
        "readme.txt",
        "=== Advanced Angular Contact Form ===\r\nTested up to: 4.9\r\nStable tag: 1.0.0\r\nVersion: 1.0.0\r\n",
        "=== Advanced Angular Contact Form ===\r\nTested up to: 6.7\r\nStable tag: 1.1.1\r\nVersion: 1.1.1\r\n",
    ),
    "contexto": (
        "readme.txt",
        "=== Contexto ===\n\nTested up to: 4.7\nStable tag: 4.3\n\nContexto is a TinyMCE plugin using TextRazor.\n\n== Changelog ==\n\n= 1.0 =\n* First release.\n",
        "=== Contexto ===\n\nTested up to: 6.7\nStable tag: 4.3\n\nContexto is a TinyMCE plugin using TextRazor.\n\n== Changelog ==\n\n= 1.1 =\n* Escaping\n\n= 1.0 =\n* First release.\n",
    ),
    "glasses-for-woocommerce": (
        "readme.txt",
        "=== ChatGPT Open AI Images & Content for WooCommerce ===\nStable tag: 2.2.0\n\n== Changelog ==\n\n= 1.0 =\n",
        "=== ChatGPT Open AI Images & Content for WooCommerce ===\nStable tag: 2.2.1\n\n== Changelog ==\n\n= 2.2.1 =\n",
    ),
    "cxc-sawa": (
        "readme.txt",
        "=== Management-screen-droptiles ===\nContributors: cxc-sawa\n\n== Changelog ==\n\n= 1.03 =\n",
        "=== Management-screen-droptiles ===\nContributors: cxc-sawa\n\n== Changelog ==\n\n= 1.04 =\n",
    ),
    "front-end-post-edit": (
        "README.txt",
        "=== custom-post-edit ===\n\nStable tag: 1.0.9\n\n== Changelog ==\n= 1.0.9 =\n",
        "=== custom-post-edit ===\n\nStable tag: 1.1.0\n\n== Changelog ==\n= 1.1.0 =\n",
    ),
}
# slug: (script path, reflected parameter, page printed around the value)
SCRIPTS = {
    "cxc-sawa": (
        "oazabir-Droptiles-db4e462/Tiles/mytile/panel.php",
        "ID",
        '<div style = "padding:5px;">\n<p></p>\n</div>\n<input type="hidden" name="id[]" value="{v}">\n',
    ),
    "front-end-post-edit": (
        "includes/customedit.php",
        "posttoedit",
        '<div data-ng-app="editpostapp">\n<input type="text" ng-init="formobject.postID = {v}" value="{v}" ng-model="formobject.postID" />\n</div>',
    ),
}
MODE = os.environ.get("MOCK_MODE", os.environ.get("MOCK_DEFAULT", "patched"))
SLUG = os.environ.get("MOCK_PRODUCT", "contexto")
VARIANT = os.environ.get("MOCK_VARIANT", "")
NAME, AFFECTED, LATER = PRODUCTS[SLUG]
BASE = os.environ.get("MOCK_PREFIX", "") + f"/wp-content/plugins/{SLUG}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "catchall":
            return self._send(200, f"<html><body>Welcome {unquote(self.path)}</body></html>", "text/html")
        if VARIANT == "echo":
            # echoes every parameter raw, but is not the plugin
            return self._send(200, f"<p>{unquote(url.query)}</p>\n", "text/html")
        if SLUG in SCRIPTS and VARIANT not in ("other", "blocked"):
            script, param, page = SCRIPTS[SLUG]
            if url.path == f"{BASE}/{script}":
                value = parse_qs(url.query).get(param, [""])[0]
                if VARIANT == "oldmarkup":
                    page = page.replace("formobject.postID", "formobject.jobID")
                if VARIANT == "intval":
                    value = "0"
                elif MODE != "vuln" or VARIANT == "handpatched":
                    value = html.escape(value)
                return self._send(200, page.replace("{v}", value), "text/html; charset=UTF-8")
        if url.path != f"{BASE}/{NAME}":
            return self._send(404, "Not found")
        if VARIANT == "oldname":
            return self._send(200, "=== Plugin Name ===\nContributors: mauriciourrego\nStable tag: 2.0.0\n")
        if VARIANT == "othername":
            return self._send(200, "=== Plugin Name ===\nContributors: someone\nStable tag: 2.0.0\n")
        if VARIANT == "other":
            return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n")
        self._send(200, AFFECTED if MODE == "vuln" else LATER)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
