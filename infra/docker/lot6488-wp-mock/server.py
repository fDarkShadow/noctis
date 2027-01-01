#!/usr/bin/env python3
"""WordPress mock for the CVE-2025-2882/2883/28872/28920/28995 feeds.

WP_PRODUCT: greenpay | sagepay | bsbm | rgm | viral
WP_MODE:    vuln | patched
WP_VARIANT: other (product absent) | catchall (patched release, every request gets the proof's answer)
            | queryonly (SagePay: only the query variable serves the page)
            | refused (rgm, viral: affected version, probe refused: version reported)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "")
VARIANT = os.environ.get("WP_VARIANT", "")
VULN = os.environ.get("WP_MODE", "patched") == "vuln" and VARIANT != "catchall"

PHPINFO = ('<!DOCTYPE html><html><head><title>PHP 8.1.2 - phpinfo()</title></head>'
           '<body><h1 class="p">PHP Version 8.1.2</h1></body></html>')
GREENPAY = "/wp-content/plugins/green-money-payment-gateway/phpinfo.php"
SAGEPAY = "/wp-content/plugins/accept-sagepay-payments-using-contact-form-7/inc/front/template/cfspzw-info.php"

# slug, readme file, title, last affected release, later release
READMES = {
    "bsbm": ("block-spam-by-math-reloaded", "readme.txt", "Block Spam By Math Reloaded", "2.2.4", "2.2.5"),
    "rgm": ("responsive-google-map", "readme.txt", "Responsive Google Map", "3.1.5", "3.1.6"),
    "viral": ("viral-loops-wp-integration", "README.txt", "Viral Loops WP Integration", "3.8.1", "3.8.2"),
}

# action and the answer of the handler when it runs for a visitor
ACTIONS = {
    "rgm": ("marker_delete", 401, '{"message":"Un-Authenticated request"}'),
    "viral": ("js_vloops_ajax_reload_campaigns", 200, ""),
}


def readme(title, version):
    if PRODUCT == "bsbm":
        log = "= V2.2.3: Released on [Jan 11, 2012]\n\n= V%s: Released on [Jan 2, 2012]\n" % version
        return "=== %s ===\nStable tag: trunk\n\n== Change Log ==\n= V2.00: Released on [March 09, 2011]\n\n%s" % (title, log)
    return "=== %s ===\nStable tag: %s\n" % (title, version)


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
        path, query = url.path, parse_qs(url.query)
        if VARIANT == "catchall" and PRODUCT in ("greenpay", "sagepay"):
            return self._send(200, PHPINFO)
        if VARIANT != "other":
            if PRODUCT == "greenpay" and path == GREENPAY:
                # the fixed file only holds the ABSPATH guard: empty reply
                return self._send(200, PHPINFO if VULN else "")
            if PRODUCT == "sagepay" and VULN:
                if path == SAGEPAY and VARIANT != "queryonly":
                    return self._send(200, PHPINFO)
                if path == "/" and "cfspzw-phpinfo" in query:
                    return self._send(200, PHPINFO)
            if PRODUCT in READMES:
                slug, name, title, last, later = READMES[PRODUCT]
                if path == "/wp-content/plugins/%s/%s" % (slug, name):
                    return self._send(200, readme(title, last if VULN else later), "text/plain; charset=UTF-8")
        if path == "/":
            return self._send(200, "<html><head></head><body>Blog</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        action = parse_qs(raw).get("action", [""])[0]
        if url.path == "/wp-admin/admin-ajax.php":
            if PRODUCT in ACTIONS:
                name, code, body = ACTIONS[PRODUCT]
                if VARIANT == "catchall":
                    return self._send(code, body)
                if action == name and VARIANT != "other":
                    if VULN and VARIANT != "refused":
                        return self._send(code, body)
                    return self._send(403, "-1")
            return self._send(400, "0")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
