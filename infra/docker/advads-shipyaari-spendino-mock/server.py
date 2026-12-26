#!/usr/bin/env python3
"""Five WordPress plugins (PHP object injection / anonymous option update), selected by WPL_PRODUCT."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("WPL_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WPL_PRODUCT", "aas")
VARIANT = os.environ.get("WPL_VARIANT", "")
PREFIX = os.environ.get("WPL_PREFIX", "")

PLUGINS = "/wp-content/plugins/"
READMES = {
    "aas": ("advanced-advertising-system/readme.txt",
            "\ufeff=== Advanced Advertising System ===\nContributors: smartdevth\nStable tag: {v}\n", "1.3.1", "1.3.2"),
    "sbdc": ("sitebuilder-dynamic-components/readme.txt",
             "=== SiteBuilder Dynamic Components ===\nContributors: sphoid\nStable tag: {v}\n", "1.0", "1.0.1"),
    "ship": ("shipyaari-shipping-managment/readme.txt",
             "=== Shipyaari Shipping Management === \nContributors: piyushmca\nStable tag: {v}\n", "1.2", "1.3"),
    "signup": ("signup-page/readme.txt",
               "=== Plugin Name ===\nContributors: sgamon\nStable tag: trunk\n\n*signup-page* creates a signup page.\n\n"
               "== Changelog ==\n\n= {v} =\n* Release.\n", "1.0", "1.0.1"),
    "spendino": ("spendino/README.md",
                 "# GR\u00dcN spendino Spendenformular - Mehr Spenden! Weniger Arbeit!\n\nContributors: gruengroup  \n"
                 "Stable tag: {v}  \n", "1.0.1", "1.0.2"),
}
ERROR_500 = '<p>There has been a critical error on this website.</p>'
HOME = ('<!DOCTYPE html><html><body><div class="aas_zone" style="visibility:hidden" data-w="300" data-h="250">'
        '</div></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _unserialize(self, data, ok):
        """PHP refuses to rebuild an empty DateTime; a fixed release does not unserialize at all."""
        if VARIANT == "waf" and "DateTime" in data:
            return self._send(500, ERROR_500)
        if VARIANT == "all500":
            return self._send(500, ERROR_500)
        if VULN and 'O:8:"DateTime":0:{}' in data:
            return self._send(500, ERROR_500)
        return self._send(200, ok)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        readme, text, old, new = READMES[PRODUCT]
        if path == PLUGINS + readme:
            if VARIANT == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            version = old if VULN or VARIANT == "backport" else new
            return self._send(200, text.format(v=version), "text/plain")
        if path != "/":
            return self._send(404, "Not found")
        if VARIANT != "closed":
            required = parse_qs(url.query).get("required")
            if PRODUCT == "ship" and required:
                return self._unserialize(required[0], HOME)
            cookie = self.headers.get("Cookie", "")
            if PRODUCT == "aas" and cookie.startswith("view_aas_campaigns="):
                return self._unserialize(unquote(cookie.split("=", 1)[1]), HOME)
        if PRODUCT == "aas" and VARIANT == "closed":
            return self._send(200, "<!DOCTYPE html><html><body>No ad here</body></html>")
        return self._send(200, HOME)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if self.path != PREFIX + "/wp-admin/admin-ajax.php" or VARIANT == "closed":
            return self._send(404, "Not found")
        action = form.get("action", [""])[0]
        if PRODUCT == "sbdc" and action == "sb_dc_render_dynamic_components":
            data = base64.b64decode(form.get("args", [""])[0]).decode("latin-1")
            return self._unserialize(data, '{"is_user_logged_in":false}')
        if PRODUCT == "signup" and (action == "signup_page_update" or VARIANT == "catchall"):
            return self._send(200, "failed0") if VULN else self._send(400, "0")
        if PRODUCT == "spendino" and (action == "change-option" or VARIANT == "catchall"):
            if VULN and VARIANT != "backport":
                return self._send(200, '{"success":false,"message":"Missing required information."}')
            return self._send(200, '{"success":false,"message":"You do not have permission to perform this action."}')
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
