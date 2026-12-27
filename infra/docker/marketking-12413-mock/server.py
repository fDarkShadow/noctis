#!/usr/bin/env python3
# Mock for CVE-2024-12413 (modes: vuln, patched, fallback, inactive, honeypot, other).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MARKETKING_MODE", "patched")


SLUG = "marketking-multivendor-marketplace-for-woocommerce"
NONCE = "5a45588482"
README = "=== MarketKing - Ultimate WooCommerce Multivendor Marketplace Solution ===\nStable tag: %s\n"
HOME = ('<html><script src="/wp-content/plugins/' + SLUG + '/public/assets/js/public.js?ver=2.0.00"></script>%s</html>')
LOCAL = '<script>var marketking_display_settings = {"security":"' + NONCE + '","ajaxurl":"/wp-admin/admin-ajax.php"};</script>'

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

    def _form(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        return {k: v[0] for k, v in parse_qs(data, keep_blank_values=True).items()}

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            return self._send(404, "Not found")
        if path == "/wp-content/plugins/" + SLUG + "/readme.txt":
            return self._send(200, README % ("2.0.25" if MODE == "patched" else "2.0.00"), "text/plain")
        if path == "/":
            if MODE == "inactive":
                return self._send(200, "<html>A blog</html>")
            return self._send(200, HOME % ("" if MODE == "fallback" else LOCAL))
        return self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if MODE == "honeypot":
            return self._send(200, "success")
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or MODE in ("other", "inactive"):
            return self._send(400, "0")
        if form.get("action") != "marketkingsavemodules":
            return self._send(400, "0")
        if form.get("security") != NONCE:
            return self._send(403, "-1")
        if MODE == "patched":
            return self._send(200, '{"success":false,"data":"Failed capability check."}', "application/json")
        return self._send(200, "success")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
