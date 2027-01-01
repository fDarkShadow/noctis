#!/usr/bin/env python3
"""WordPress mock for CVE-2025-13920, -13930, -13950, -13956 and -13964.

PRODUCT picks the plugin, LOT6464_MODE vuln or patched. LOT_CASE: "other" serves another plugin's
readme, "noreadme" hides the readme, "blocked" refuses the AJAX / REST probe.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "")
VULN = os.environ.get("LOT6464_MODE", "patched") == "vuln"
CASE = os.environ.get("LOT_CASE", "")

# product -> (slug, readme file, readme title, vulnerable release, fixed release)
PLUGINS = {
    "wdk": ("wpdirectorykit", "README.txt", "WP Directory Kit", "1.4.9", "1.5.0"),
    "wooccm": ("woocommerce-checkout-manager", "readme.txt",
               "Checkout Field Manager (Checkout Manager) for WooCommerce", "7.8.5", "7.8.6"),
    "onesignal": ("onesignal-free-web-push-notifications", "readme.txt",
                  "OneSignal - Web Push Notifications", "3.6.1", "3.6.2"),
    "lpstats": ("learnpress", "readme.txt", "LearnPress - WordPress LMS Plugin", "4.3.1", "4.3.2.1"),
    "lpedit": ("learnpress", "readme.txt", "LearnPress - WordPress LMS Plugin", "4.3.1", "4.3.3"),
}

STATS = (
    '{"status":"success","message":"","data":"<li class=\\"count-number total-raised\\">0<\\/li>'
    '<li class=\\"counter-number order-completed\\">0<\\/li>"}'
)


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

    def _front(self):
        return ('<html><head><script id="lpData">\nvar lpData = {"site_url":"http:\\/\\/lab",'
                '"user_id":"0","nonce":"0123456789"};\n</script></head><body>Lab</body></html>')

    def do_GET(self):
        url = urlsplit(self.path)
        slug, readme, title, vuln_release, fixed = PLUGINS[PRODUCT]
        if url.path == f"/wp-content/plugins/{slug}/{readme}" and CASE != "noreadme":
            if CASE == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n", "text/plain")
            release = vuln_release if VULN else fixed
            return self._send(200, f"=== {title} ===\nStable tag: {release}\n", "text/plain")
        if PRODUCT == "lpstats" and url.path == "/wp-json/lp/v1/orders/statistic":
            if VULN and CASE not in ("other", "blocked"):
                return self._send(200, STATS, "application/json")
            return self._send(404, '{"code":"rest_no_route"}', "application/json")
        if url.path == "/":
            return self._send(200, self._front())
        return self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        field = lambda name: form.get(name, [""])[0]
        if PRODUCT == "wdk" and url.path == "/wp-admin/admin-ajax.php":
            # The fixed release 1.5.0 still answers this query: only the version separates it.
            if CASE == "blocked":
                return self._send(403, "-1")
            if (field("action") == "wdk_public_action" and field("function") == "select_2_ajax"
                    and field("table") == "user_m" and field("limit") == "1" and field("q[term]").startswith("noctis")):
                return self._send(200, '{"message":"No message returned!","pagination":true,"output":[],'
                                  '"errors":"","success":true,"results":[]}', "application/json")
            return self._send(400, "0")
        if PRODUCT == "lpedit" and parse_qs(url.query).get("lp-load-ajax", [""])[0] == "update_items_position":
            if field("nonce") != "0123456789" or field("data") != '{"course_id":0}':
                return self._send(400, "Invalid request!")
            if VULN and CASE not in ("other", "blocked"):
                return self._send(200, '{"status":"error","message":"Course not found","data":{}}',
                                  "application/json")
            return self._send(200, self._front())
        return self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
